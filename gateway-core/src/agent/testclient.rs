use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::{Bytes as WsBytes, Message};
use tokio_tungstenite::{client_async_with_config, WebSocketStream};

use crate::agent::stream::WsByteStream;
use crate::agent::wire::{self, Frame, MsgType};
use crate::agent::{ws_config, CONTROL_PATH, DIALBACK_PATH};
use crate::pbagent::{
    AgentHello, DialBackAuth, DialBackErrorCode, DialBackRequest, DialBackResult, Pong, StreamOpen,
};

pub type ClientWs = WebSocketStream<TlsStream<TcpStream>>;

#[derive(Clone)]
pub struct AgentClient {
    pub endpoint: String,
    pub server_name: String,
    pub ca_der: Vec<Vec<u8>>,
    pub cert_der: Vec<u8>,
    pub key_pkcs8_der: Vec<u8>,
    pub node_name: String,
    /// The node's local sshd. **Local config, never from the wire.**
    pub splice_addr: String,
    pub max_frame_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct Negotiated {
    pub ver: u8,
    pub heartbeat_interval_secs: u32,
    pub max_frame_bytes: usize,
}

impl AgentClient {
    fn tls_config(&self) -> anyhow::Result<Arc<ClientConfig>> {
        crate::tls::install_ring_provider();
        let mut roots = RootCertStore::empty();
        for der in &self.ca_der {
            roots.add(CertificateDer::from(der.clone()))?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(self.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8_der.clone())),
            )?;
        Ok(Arc::new(config))
    }

    pub async fn connect(&self, endpoint: &str, path: &str) -> anyhow::Result<ClientWs> {
        let authority = endpoint
            .strip_prefix("wss://")
            .ok_or_else(|| anyhow::anyhow!("dial-back endpoint must be wss://: {endpoint}"))?
            .trim_end_matches('/');
        let tcp = TcpStream::connect(authority).await?;
        tcp.set_nodelay(true)?;

        let name = ServerName::try_from(self.server_name.clone())?;
        let tls = TlsConnector::from(self.tls_config()?)
            .connect(name, tcp)
            .await?;

        // The Host header carries the Gateway's NAME (what its certificate says), while
        // the TCP connection went to the address the signal carried.
        let url = format!("wss://{}{path}", self.server_name);
        let (ws, _resp) =
            client_async_with_config(url, tls, Some(ws_config(self.max_frame_bytes))).await?;
        Ok(ws)
    }

    pub async fn hello(&self, ws: &mut ClientWs) -> anyhow::Result<Negotiated> {
        let hello = AgentHello {
            component: Some(crate::agent::wire_component_info()),
        };
        let ver = crate::agent::WIRE_PROTOCOL_MAX.0 as u8;
        ws.send(Message::Binary(WsBytes::from(wire::encode_msg(
            ver,
            MsgType::Hello,
            &hello,
        ))))
        .await?;

        let frame = self.next_frame(ws, ver).await?;
        match frame.msg_type {
            MsgType::HelloAck => {
                let ack = wire::as_hello_ack(&frame)?;
                let selected = ack
                    .selected
                    .ok_or_else(|| anyhow::anyhow!("HELLO_ACK carried no version"))?;
                Ok(Negotiated {
                    ver: selected.major as u8,
                    heartbeat_interval_secs: ack.heartbeat_interval_secs,
                    max_frame_bytes: ack.max_frame_bytes as usize,
                })
            }
            MsgType::VersionReject => anyhow::bail!("gateway rejected our protocol version"),
            other => anyhow::bail!("unexpected preface frame {other:?}"),
        }
    }

    pub async fn next_frame(&self, ws: &mut ClientWs, ver: u8) -> anyhow::Result<Frame> {
        loop {
            let msg = ws
                .next()
                .await
                .ok_or_else(|| anyhow::anyhow!("connection closed"))??;
            match msg {
                Message::Binary(bytes) => {
                    // The preface reply may carry the Gateway's own major; accept the
                    // byte as-is and let the caller judge.
                    let seen = *bytes.first().unwrap_or(&ver);
                    return Ok(wire::decode(bytes, self.max_frame_bytes, seen)?);
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => anyhow::bail!("gateway closed the connection"),
                other => anyhow::bail!("unexpected websocket message: {other:?}"),
            }
        }
    }

    pub async fn run_control(
        &self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> anyhow::Result<()> {
        let mut ws = self.connect(&self.endpoint, CONTROL_PATH).await?;
        let negotiated = self.hello(&mut ws).await?;
        let ver = negotiated.ver;
        tracing::info!(node = %self.node_name, ver, "agent control channel registered");

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                msg = ws.next() => {
                    let Some(msg) = msg else { return Ok(()) };
                    let Message::Binary(bytes) = msg? else { continue };
                    let frame = wire::decode(bytes, negotiated.max_frame_bytes, ver)?;
                    match frame.msg_type {
                        MsgType::Ping => {
                            let nonce = wire::as_ping(&frame)?.nonce;
                            ws.send(Message::Binary(WsBytes::from(wire::encode_msg(ver, MsgType::Pong, &Pong { nonce })))).await?;
                        }
                        MsgType::DialBackRequest => {
                            let req = wire::as_dial_back_request(&frame)?;
                            if req.node_name != self.node_name {
                                ws.send(Message::Binary(WsBytes::from(wire::encode_msg(ver, MsgType::DialBackResult, &DialBackResult {
                                    request_id: req.request_id,
                                    accepted: false,
                                    error: DialBackErrorCode::Refused as i32,
                                })))).await?;
                                continue;
                            }
                            ws.send(Message::Binary(WsBytes::from(wire::encode_msg(ver, MsgType::DialBackResult, &DialBackResult {
                                request_id: req.request_id.clone(),
                                accepted: true,
                                error: DialBackErrorCode::Unspecified as i32,
                            })))).await?;

                            let me = self.clone();
                            tokio::spawn(async move {
                                if let Err(e) = me.serve_dial_back(req).await {
                                    tracing::warn!(error = %e, "dial-back failed");
                                }
                            });
                        }
                        MsgType::Error => {
                            let err = wire::as_wire_error(&frame)?;
                            anyhow::bail!("gateway wire error (code {})", err.code);
                        }
                        other => anyhow::bail!("unexpected control frame {other:?}"),
                    }
                }
            }
        }
    }

    pub async fn send_frame(
        &self,
        ws: &mut ClientWs,
        ver: u8,
        msg_type: MsgType,
        payload: &[u8],
    ) -> anyhow::Result<()> {
        ws.send(Message::Binary(WsBytes::from(wire::encode(
            ver, msg_type, payload,
        ))))
        .await?;
        Ok(())
    }

    pub async fn serve_dial_back(&self, req: DialBackRequest) -> anyhow::Result<()> {
        let mut ws = self.connect(&req.dial_back_endpoint, DIALBACK_PATH).await?;
        let negotiated = self.hello(&mut ws).await?;
        let ver = negotiated.ver;

        ws.send(Message::Binary(WsBytes::from(wire::encode_msg(
            ver,
            MsgType::DialBackAuth,
            &DialBackAuth {
                token: req.token,
                request_id: req.request_id,
            },
        ))))
        .await?;

        let frame = self.next_frame(&mut ws, ver).await?;
        if frame.msg_type != MsgType::DialBackAccept {
            anyhow::bail!("dial-back refused: {:?}", frame.msg_type);
        }

        let mut node = TcpStream::connect(&self.splice_addr).await?;
        node.set_nodelay(true)?;

        ws.send(Message::Binary(WsBytes::from(wire::encode_msg(
            ver,
            MsgType::StreamOpen,
            &StreamOpen {},
        ))))
        .await?;

        let mut spliced = WsByteStream::new(ws, ver, negotiated.max_frame_bytes);
        let _ = tokio::io::copy_bidirectional(&mut spliced, &mut node).await;
        Ok(())
    }

    pub async fn run_forever(&self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let mut backoff = Duration::from_millis(200);
        loop {
            let sd = {
                let mut sd = shutdown.clone();
                async move {
                    let _ = sd.wait_for(|v| *v).await;
                }
            };
            match self.run_control(sd).await {
                Ok(()) => backoff = Duration::from_millis(200),
                Err(e) => tracing::warn!(error = %e, "control channel dropped; reconnecting"),
            }
            if *shutdown.borrow() {
                return;
            }
            // Backoff WITH jitter: a fleet that dropped together (a Gateway restart) must
            // not reconnect in lockstep. `[0.5, 1.5)` of the current backoff - a test
            // double that violated the spec would be a bad oracle.
            let jittered = {
                let f = 0.5
                    + f64::from(getrandom::u32().expect("the OS CSPRNG is available"))
                        / f64::from(u32::MAX);
                backoff.mul_f64(f)
            };
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|v| *v) => return,
                _ = tokio::time::sleep(jittered) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }
}
