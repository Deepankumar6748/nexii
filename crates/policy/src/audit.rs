use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct AuditRecordInput {
    pub ts: i64,
    pub capability: String,
    pub args_hash: String,
    pub decision: String,
    pub channel: String,
    pub turn_id: String,
    pub tainted: bool,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn compute_chain_hash(prev_hash: &str, rec: &AuditRecordInput) -> String {
    let payload = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        prev_hash,
        rec.ts,
        rec.capability,
        rec.args_hash,
        rec.decision,
        rec.channel,
        rec.turn_id,
        u8::from(rec.tainted),
    );
    sha256_hex(payload.as_bytes())
}

pub fn verify_chain(records: &[(String, AuditRecordInput, String)]) -> bool {
    let mut expected_prev = "GENESIS".to_string();
    for (prev_hash, input, recorded_hash) in records {
        if prev_hash != &expected_prev {
            return false;
        }
        let recomputed = compute_chain_hash(prev_hash, input);
        if &recomputed != recorded_hash {
            return false;
        }
        expected_prev = recorded_hash.clone();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_audit_chain_tampering() {
        let r1 = AuditRecordInput {
            ts: 1000,
            capability: "fs.read.github_root".into(),
            args_hash: "abc".into(),
            decision: "allow".into(),
            channel: "cli".into(),
            turn_id: "t1".into(),
            tainted: false,
        };
        let h1 = compute_chain_hash("GENESIS", &r1);
        let r2 = AuditRecordInput {
            ts: 1001,
            capability: "schedule".into(),
            args_hash: "def".into(),
            decision: "allow".into(),
            channel: "cli".into(),
            turn_id: "t2".into(),
            tainted: true,
        };
        let h2 = compute_chain_hash(&h1, &r2);

        let valid = vec![
            ("GENESIS".into(), r1.clone(), h1.clone()),
            (h1.clone(), r2.clone(), h2.clone()),
        ];
        assert!(verify_chain(&valid));

        let mut tampered = valid.clone();
        tampered[0].1.decision = "deny".into();
        assert!(!verify_chain(&tampered));
    }
}
