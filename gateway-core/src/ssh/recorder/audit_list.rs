//! The two audit lists a `FinalizeRecordingRequest` carries, each bounded so the request stays
//! well inside the Control Plane's inbound limit (`recording.proto`, SIZE). Without a bound, a
//! long SFTP session produced a finalize the Control Plane refused for its size, and the
//! recording was never committed.

/// `FinalizeRecordingRequest.sftp_audit`.
pub(crate) const SFTP_AUDIT_FIELD: u32 = 6;
pub(crate) const SFTP_AUDIT_MAX_ENTRIES: usize = 4096;
pub(crate) const SFTP_AUDIT_MAX_BYTES: usize = 1024 * 1024;

/// `FinalizeRecordingRequest.tunnel_audit`.
pub(crate) const TUNNEL_AUDIT_FIELD: u32 = 8;
pub(crate) const TUNNEL_AUDIT_MAX_ENTRIES: usize = 4096;
pub(crate) const TUNNEL_AUDIT_MAX_BYTES: usize = 512 * 1024;

/// One bounded list. Entries are kept in capture order. The first entry that would take the
/// list past either bound is dropped, and so is every entry after it, so what the Control Plane
/// receives is always the first entries captured; `omitted` counts the rest.
#[derive(Debug)]
pub(crate) struct BoundedAuditList<T> {
    field: u32,
    max_entries: usize,
    max_bytes: usize,
    entries: Vec<T>,
    encoded_bytes: usize,
    omitted: u64,
}

impl<T: prost::Message> BoundedAuditList<T> {
    pub(crate) fn new(field: u32, max_entries: usize, max_bytes: usize) -> Self {
        Self {
            field,
            max_entries,
            max_bytes,
            entries: Vec::new(),
            encoded_bytes: 0,
            omitted: 0,
        }
    }

    pub(crate) fn sftp() -> Self {
        Self::new(
            SFTP_AUDIT_FIELD,
            SFTP_AUDIT_MAX_ENTRIES,
            SFTP_AUDIT_MAX_BYTES,
        )
    }

    pub(crate) fn tunnel() -> Self {
        Self::new(
            TUNNEL_AUDIT_FIELD,
            TUNNEL_AUDIT_MAX_ENTRIES,
            TUNNEL_AUDIT_MAX_BYTES,
        )
    }

    pub(crate) fn push(&mut self, entry: T) {
        // What the entry adds to the encoded request: its tag, length prefix and body.
        let size = prost::encoding::message::encoded_len(self.field, &entry);
        if self.omitted > 0
            || self.entries.len() >= self.max_entries
            || self.encoded_bytes + size > self.max_bytes
        {
            self.omitted += 1;
            return;
        }
        self.encoded_bytes += size;
        self.entries.push(entry);
    }

    /// The kept entries and the count left out, leaving the list empty.
    pub(crate) fn take(&mut self) -> (Vec<T>, u64) {
        let entries = std::mem::take(&mut self.entries);
        let omitted = std::mem::take(&mut self.omitted);
        self.encoded_bytes = 0;
        (entries, omitted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::{FileTransferAudit, FinalizeRecordingRequest, TunnelAudit};
    use prost::Message;

    fn transfer(path: String) -> FileTransferAudit {
        FileTransferAudit {
            operation: "write".into(),
            path,
            direction: "upload".into(),
            size: 4096,
            sha256: format!("sha256:{}", "ab".repeat(32)),
        }
    }

    #[test]
    fn keeps_the_first_entries_up_to_the_entry_bound_and_counts_the_rest() {
        let mut list = BoundedAuditList::sftp();
        for i in 0..5000 {
            list.push(transfer(format!("/srv/f{i}")));
        }
        let (kept, omitted) = list.take();
        assert_eq!(kept.len(), SFTP_AUDIT_MAX_ENTRIES);
        assert_eq!(omitted, 5000 - SFTP_AUDIT_MAX_ENTRIES as u64);
        assert_eq!(kept[0].path, "/srv/f0");
        assert_eq!(kept.last().unwrap().path, "/srv/f4095");
    }

    #[test]
    fn the_byte_bound_holds_the_encoded_list_within_its_budget() {
        let mut list = BoundedAuditList::sftp();
        let long = "p".repeat(4000);
        for i in 0..1000 {
            list.push(transfer(format!("/{long}/{i}")));
        }
        let (kept, omitted) = list.take();
        assert!(
            kept.len() < 1000,
            "4 KiB paths exhaust the 1 MiB budget first"
        );
        assert_eq!(kept.len() as u64 + omitted, 1000);

        // Measured the way the Control Plane receives it: the encoded request.
        let req = FinalizeRecordingRequest {
            sftp_audit: kept,
            ..Default::default()
        };
        assert!(req.encoded_len() <= SFTP_AUDIT_MAX_BYTES);
        let one_more = prost::encoding::message::encoded_len(
            SFTP_AUDIT_FIELD,
            &transfer(format!("/{long}/x")),
        );
        assert!(
            req.encoded_len() + one_more > SFTP_AUDIT_MAX_BYTES,
            "the list is full, not merely short"
        );
    }

    #[test]
    fn once_an_entry_is_dropped_every_later_one_is_dropped_too() {
        let mut list = BoundedAuditList::new(SFTP_AUDIT_FIELD, 10, 300);
        list.push(transfer("/a".into()));
        list.push(transfer("/".repeat(400)));
        // Small enough to fit the remaining budget, but it came after a drop.
        list.push(transfer("/b".into()));
        let (kept, omitted) = list.take();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].path, "/a");
        assert_eq!(omitted, 2);
    }

    #[test]
    fn the_tunnel_list_has_its_own_bounds() {
        let mut list = BoundedAuditList::tunnel();
        for i in 0..(TUNNEL_AUDIT_MAX_ENTRIES + 7) {
            list.push(TunnelAudit {
                capability: "port_forward_local".into(),
                direction: "local".into(),
                target: format!("db{i}:5432"),
                bytes_in: 1,
                bytes_out: 1,
                duration_seconds: 1,
            });
        }
        let (kept, omitted) = list.take();
        assert_eq!(kept.len(), TUNNEL_AUDIT_MAX_ENTRIES);
        assert_eq!(omitted, 7);
        let req = FinalizeRecordingRequest {
            tunnel_audit: kept,
            ..Default::default()
        };
        assert!(req.encoded_len() <= TUNNEL_AUDIT_MAX_BYTES);
    }

    #[test]
    fn the_worst_case_request_fits_the_control_planes_inbound_limit() {
        const CP_INBOUND_LIMIT: usize = 4 * 1024 * 1024;
        let mut sftp = BoundedAuditList::sftp();
        let mut tunnel = BoundedAuditList::tunnel();
        for i in 0..10_000 {
            sftp.push(transfer(format!("/{}/{i}", "p".repeat(4000))));
            tunnel.push(TunnelAudit {
                capability: "port_forward_local".into(),
                direction: "local".into(),
                target: format!("{}:{i}", "h".repeat(30_000)),
                ..Default::default()
            });
        }
        let (sftp_audit, sftp_audit_omitted) = sftp.take();
        let (tunnel_audit, tunnel_audit_omitted) = tunnel.take();
        let req = FinalizeRecordingRequest {
            recording_id: "0190a6e5-0000-7000-8000-00000000c001".into(),
            hash_chain_head: format!("sha256:{}", "0".repeat(64)),
            content_digest: format!("sha256:{}", "0".repeat(64)),
            object_version_id: "v".repeat(1024),
            sftp_audit,
            tunnel_audit,
            sftp_audit_omitted,
            tunnel_audit_omitted,
            ..Default::default()
        };
        assert!(sftp_audit_omitted > 0 && tunnel_audit_omitted > 0);
        assert!(req.encoded_len() < CP_INBOUND_LIMIT / 2);
    }
}
