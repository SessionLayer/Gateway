//! Reads a finalized SLREC2 recording object with the customer PRIVATE key, through the
//! Gateway's own reader (`ssh::recorder::reader`), and reports both verdicts of SLREC2
//! spec 10.2. `tests/fullstack/run.sh` uses it to prove that the session bytes are
//! present and recoverable, and that the object authenticates against the Control
//! Plane's record of it.
//!
//! Usage: decrypt_recording [--record <record.json>] [--allow-unanchored] [--payload]
//!                          [--forensic] <customer_key.pkcs8.der> <object>
//!
//! `record.json` is the Control Plane's `RecordingResource` (or the export file of spec
//! 13.3), handed over by the operator: `id`, `status`, `sizeBytes`, `contentDigest`,
//! `hashChainHead`, `kid`, `containerFormat`.
//!
//! Output: `KEY=value` lines (`STRUCTURE`, `ERROR`, `INCOMPLETE_REASON`,
//! `AUTHENTICITY`, `MISMATCH`, `AUTHENTICATED`, `RECORD_SOURCE`, `KID`, `CHAIN_HEAD`),
//! then, with `--payload`, a line `PAYLOAD:` and the decrypted payload as raw bytes
//! (terminal control sequences included, spec 15.6). The payload is written only for a
//! COMPLETE or TRUNCATED object that does not contradict the record (spec 10.5).
//!
//! `--forensic` implies `--payload`, and for an INCOMPLETE object (a spool file the
//! Gateway kept in quarantine after a crash, say) writes `FORENSIC=` lines and then,
//! after `PAYLOAD:`, the plaintext of the frames that verified, in order, up to the last
//! complete record (`Outcome::incomplete_prefix`). It exits 9 for that, never 0.
//!
//! The exit status follows spec 10.6: 0 only for COMPLETE and authenticated, unless
//! `--allow-unanchored`; 9 for an INCOMPLETE prefix written under `--forensic`.

use std::io::Write;

use gateway_core::ssh::recorder::reader::{
    self, Authenticity, CpRecord, ErrorCode, Keyring, Structure,
};
use gateway_core::ssh::recorder::slrec2;
use p256::pkcs8::DecodePrivateKey;

const USAGE: &str = "usage: decrypt_recording [--record <record.json>] [--allow-unanchored] [--payload] [--forensic] <customer_key.pkcs8.der> <object>";

/// The exit status for an INCOMPLETE object whose verified prefix `--forensic` wrote.
const EXIT_FORENSIC: i32 = 9;

fn record_from(path: &str) -> anyhow::Result<CpRecord> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_owned();
    Ok(CpRecord {
        id: s("id"),
        status: s("status"),
        size_bytes: v.get("sizeBytes").and_then(|x| x.as_u64()),
        content_digest: s("contentDigest"),
        hash_chain_head: s("hashChainHead"),
        kid: s("kid"),
        container_format: v
            .get("containerFormat")
            .and_then(|x| x.as_str())
            .map(str::to_owned),
    })
}

fn main() -> anyhow::Result<()> {
    let mut record_path = None;
    let mut allow_unanchored = false;
    let mut payload = false;
    let mut forensic = false;
    let mut positional = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--record" => record_path = Some(args.next().ok_or_else(|| anyhow::anyhow!(USAGE))?),
            "--allow-unanchored" => allow_unanchored = true,
            "--payload" => payload = true,
            "--forensic" => {
                forensic = true;
                payload = true;
            }
            _ => positional.push(a),
        }
    }
    let [key_path, obj_path] = positional.as_slice() else {
        anyhow::bail!(USAGE);
    };

    let secret = p256::SecretKey::from_pkcs8_der(&std::fs::read(key_path)?)
        .map_err(|e| anyhow::anyhow!("parse customer key {key_path}: {e}"))?;
    let object = std::fs::read(obj_path)?;
    let record = record_path.as_deref().map(record_from).transpose()?;
    let mut ring = Keyring::new();
    ring.insert(secret);
    let out = reader::read(&object, &ring, record.as_ref());

    let mut w = std::io::stdout().lock();
    let structure = match out.structure {
        Structure::Complete => "complete",
        Structure::Truncated => "truncated",
        Structure::Incomplete(_) => "incomplete",
        Structure::Invalid { .. } => "invalid",
    };
    writeln!(w, "STRUCTURE={structure}")?;
    match out.structure {
        Structure::Invalid { code, frame_index } => {
            writeln!(w, "ERROR={code}")?;
            if let Some(i) = frame_index {
                writeln!(w, "ERROR_FRAME_INDEX={i}")?;
            }
            if code == ErrorCode::UnsupportedFormat && object.starts_with(b"SLREC1") {
                eprintln!(
                    "the object is SLREC1, the pre-1.0 recording format, which 1.0 does not read"
                );
            }
        }
        Structure::Incomplete(r) => writeln!(w, "INCOMPLETE_REASON={}", r.as_str())?,
        _ => {}
    }
    let authenticity = match out.authenticity {
        Authenticity::Anchored => "anchored",
        Authenticity::Unanchored => "unanchored",
        Authenticity::NoAnchor => "no_anchor",
        Authenticity::Mismatch(f) => {
            writeln!(w, "MISMATCH={}", f.as_str())?;
            "mismatch"
        }
    };
    writeln!(w, "AUTHENTICITY={authenticity}")?;
    writeln!(w, "AUTHENTICATED={}", out.authenticated())?;
    writeln!(
        w,
        "RECORD_SOURCE={}",
        if record.is_some() {
            "operator-supplied"
        } else {
            "none"
        }
    )?;
    if let Some(kid) = out.kid {
        writeln!(w, "KID={}", slrec2::hex_lower(&kid))?;
    }
    writeln!(w, "CHAIN_HEAD={}", slrec2::format_sha256(&out.chain_head))?;
    let presentable = matches!(out.structure, Structure::Complete | Structure::Truncated)
        && !matches!(out.authenticity, Authenticity::Mismatch(_));
    let prefix = if forensic {
        out.incomplete_prefix()
    } else {
        None
    };
    if let (Some(prefix), Structure::Incomplete(reason)) = (prefix, out.structure) {
        writeln!(
            w,
            "FORENSIC=INCOMPLETE ({}): the frames that verified, up to the last complete record; not a complete recording{}",
            reason.as_str(),
            if out.authenticated() {
                ""
            } else {
                ", NOT AUTHENTICATED"
            }
        )?;
        writeln!(
            w,
            "FORENSIC_BYTES={} of {}",
            prefix.len(),
            out.payload.len()
        )?;
        writeln!(w, "PAYLOAD:")?;
        w.write_all(prefix)?;
    } else if payload && presentable {
        writeln!(w, "PAYLOAD:")?;
        w.write_all(&out.payload)?;
    } else if payload {
        eprintln!("the payload is not written: the object is not a COMPLETE or TRUNCATED recording that matches the record");
    }
    w.flush()?;

    // The exit statuses RECOMMENDED by spec 10.6, the first matching row winning.
    let not_authenticated = matches!(
        out.authenticity,
        Authenticity::Unanchored | Authenticity::NoAnchor
    );
    let code = match (out.structure, out.authenticity) {
        (_, Authenticity::Mismatch(_)) => 5,
        (
            Structure::Invalid {
                code:
                    ErrorCode::UnsupportedFormat
                    | ErrorCode::UnsupportedAlg
                    | ErrorCode::UnsupportedFlags,
                ..
            },
            _,
        ) => 6,
        (
            Structure::Invalid {
                code: ErrorCode::UnknownKey,
                ..
            },
            _,
        ) => 7,
        (Structure::Invalid { .. }, _) => 1,
        (Structure::Incomplete(_), _) if prefix.is_some() => EXIT_FORENSIC,
        (Structure::Incomplete(_), _) => 4,
        (Structure::Truncated, _) if not_authenticated => 8,
        (Structure::Truncated, _) => 3,
        (Structure::Complete, _) if not_authenticated && !allow_unanchored => 2,
        (Structure::Complete, _) => {
            if not_authenticated {
                eprintln!("COMPLETE, NOT AUTHENTICATED: no Control Plane content digest was supplied to anchor the object");
            }
            0
        }
    };
    std::process::exit(code);
}
