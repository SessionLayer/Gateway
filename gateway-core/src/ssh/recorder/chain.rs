use sha2::{Digest, Sha256};

/// The SLREC2 hash chain (spec 8): `H_0 = 0^32`, `H_k = SHA-256(H_(k-1) || r_k)` over
/// the LF-terminated records of the payload, absorbed incrementally in whatever pieces
/// the bytes arrive. A partial record at the end is held in `current` and is not part
/// of the chain.
#[derive(Clone)]
pub struct ChainState {
    head: [u8; 32],
    count: u64,
    current: Option<Sha256>,
}

impl Default for ChainState {
    fn default() -> Self {
        Self::new()
    }
}

impl ChainState {
    pub fn new() -> Self {
        Self {
            head: [0u8; 32],
            count: 0,
            current: None,
        }
    }

    pub fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let head = self.head;
            let h = self.current.get_or_insert_with(|| {
                let mut h = Sha256::new();
                h.update(head);
                h
            });
            match data.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    h.update(&data[..=i]);
                    self.head = self.current.take().expect("set above").finalize().into();
                    self.count += 1;
                    data = &data[i + 1..];
                }
                None => {
                    h.update(data);
                    return;
                }
            }
        }
    }

    pub fn head(&self) -> [u8; 32] {
        self.head
    }

    /// The number of complete records absorbed.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// `"sha256:" || hex(head)`, the form sent to the Control Plane.
    pub fn head_hex(&self) -> String {
        format_sha256(&self.head)
    }
}

/// `chain(P)` for a whole payload: `(head, count)`.
pub fn chain_of(payload: &[u8]) -> ([u8; 32], u64) {
    let mut c = ChainState::new();
    c.absorb(payload);
    (c.head, c.count)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    s
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex_lower(&digest))
}

pub fn format_sha256(digest: &[u8]) -> String {
    format!("sha256:{}", hex_lower(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head_of(records: &[&[u8]]) -> String {
        let mut c = ChainState::new();
        for r in records {
            c.absorb(r);
        }
        c.head_hex()
    }

    #[test]
    fn head_is_the_chain_of_the_records() {
        let mut h = [0u8; 32];
        for rec in [&b"{\"version\":2}\n"[..], &b"[0.5,\"o\",\"x\"]\n"[..]] {
            let mut d = Sha256::new();
            d.update(h);
            d.update(rec);
            h = d.finalize().into();
        }
        let (head, count) = chain_of(b"{\"version\":2}\n[0.5,\"o\",\"x\"]\n");
        assert_eq!((head, count), (h, 2));
        assert_eq!(chain_of(b""), ([0u8; 32], 0));
    }

    #[test]
    fn the_split_of_the_bytes_does_not_matter_and_a_partial_record_is_left_out() {
        let p = b"{\"version\":2}\n[0.5,\"o\",\"x\"]\npartial";
        let whole = chain_of(p);
        for step in 1..p.len() {
            let mut c = ChainState::new();
            for piece in p.chunks(step) {
                c.absorb(piece);
            }
            assert_eq!((c.head(), c.count()), whole, "pieces of {step}");
        }
        assert_eq!(whole, chain_of(&p[..p.len() - "partial".len()]));
    }

    #[test]
    fn head_changes_when_a_record_is_altered() {
        assert_ne!(
            head_of(&[b"rec-0\n", b"rec-1\n", b"rec-2\n"]),
            head_of(&[b"rec-0\n", b"rec-XX\n", b"rec-2\n"]),
            "altering a record must change the head"
        );
    }

    #[test]
    fn head_changes_when_a_record_is_removed_or_reordered() {
        let full = head_of(&[b"a\n", b"b\n", b"c\n"]);
        assert_ne!(full, head_of(&[b"a\n", b"c\n"]), "removal breaks the head");
        assert_ne!(
            full,
            head_of(&[b"a\n", b"c\n", b"b\n"]),
            "reordering breaks the head"
        );
    }

    #[test]
    fn head_format_is_sha256_hex() {
        let head = head_of(&[b"x\n"]);
        assert!(head.starts_with("sha256:"));
        assert_eq!(head.len(), "sha256:".len() + 64);
        assert!(head["sha256:".len()..]
            .chars()
            .all(|c| c.is_ascii_hexdigit()));
    }
}
