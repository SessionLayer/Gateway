//! Listening sockets taken ahead of the server that serves them.
//!
//! A Gateway that drops privileges takes its sockets as root, since the SSH port may
//! be privileged, and builds its servers only after the drop. The socket listens from
//! the start, so no other process can take the port in between, as it could take a
//! port bound with `SO_REUSEADDR` but not yet listening. A client that connects
//! before the server is built waits in the backlog; nothing reads from it until the
//! Gateway serves.

use std::io;
use std::net::ToSocketAddrs;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;

/// The backlog of tokio's `TcpListener::bind`, so a socket taken ahead listens the
/// same way.
const BACKLOG: i32 = 1024;

/// Binds `addr` and listens on it the way tokio's `TcpListener::bind` does
/// (`SO_REUSEADDR`, a backlog of 1024, the first address `addr` resolves to that
/// binds), but without a runtime. The socket is non-blocking, for [`listener`].
pub fn bind(addr: &str) -> io::Result<std::net::TcpListener> {
    let mut last = None;
    for a in addr.to_socket_addrs()? {
        let socket = Socket::new(Domain::for_address(a), Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        match socket.bind(&a.into()).and_then(|()| socket.listen(BACKLOG)) {
            Ok(()) => return Ok(socket.into()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{addr} resolves to no address"),
        )
    }))
}

/// The listener for `addr`: `taken`, the socket [`bind`] took ahead, or else `addr`
/// freshly bound.
pub async fn listener(addr: &str, taken: Option<std::net::TcpListener>) -> io::Result<TcpListener> {
    match taken {
        Some(socket) => TcpListener::from_std(socket),
        None => TcpListener::bind(addr).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_taken_ahead_holds_its_port() {
        let taken = bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap().to_string();
        let err = bind(&addr).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
    }

    #[tokio::test]
    async fn a_client_that_connects_early_is_served_once_the_server_listens() {
        let taken = bind("127.0.0.1:0").unwrap();
        let addr = taken.local_addr().unwrap();
        let early = std::net::TcpStream::connect(addr).unwrap();

        let listener = listener("ignored when a socket is given", Some(taken))
            .await
            .unwrap();
        assert_eq!(listener.local_addr().unwrap(), addr);
        let (accepted, from) = listener.accept().await.unwrap();
        assert_eq!(from, early.local_addr().unwrap());
        drop(accepted);
    }

    #[tokio::test]
    async fn without_a_socket_the_address_is_bound_as_before() {
        let listener = listener("127.0.0.1:0", None).await.unwrap();
        assert!(listener.local_addr().unwrap().port() > 0);
    }

    #[test]
    fn an_unresolvable_address_is_an_error() {
        assert!(bind("not an address").is_err());
    }
}
