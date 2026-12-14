use anyhow::Result;
use chrono::{DateTime, Duration, Utc};
use core_types::DeviceRole;
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use subtle::ConstantTimeEq;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCredentials {
    pub device_id: String,
    pub device_name: String,
    pub device_key_hex: String,
    pub brain_cert_sha256: String,
    pub paired_at: DateTime<Utc>,
    #[serde(default = "legacy_device_expiry")]
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub role: DeviceRole,
}

fn legacy_device_expiry() -> DateTime<Utc> {
    Utc::now() + Duration::days(90)
}

#[derive(Debug, Clone)]
struct ActivePairingWindow {
    code: String,
    expires_at: DateTime<Utc>,
    failed_attempts: u32,
    role: DeviceRole,
}

#[derive(Debug, Default)]
pub struct PairingManager {
    window: Mutex<Option<ActivePairingWindow>>,
}

impl PairingManager {
    /// Opens a single-use 60-second pairing window returning a 6-digit code.
    pub fn open_window(&self) -> (String, DateTime<Utc>) {
        self.open_window_for(DeviceRole::Desktop)
    }

    pub fn open_window_for(&self, role: DeviceRole) -> (String, DateTime<Utc>) {
        let mut rng = rand::rng();
        let code_num: u32 = rng.random_range(100_000..=999_999);
        let code = format!("{code_num:06}");
        let expires_at = Utc::now() + Duration::seconds(60);
        let mut guard = self.window.lock().expect("pairing mutex");
        *guard = Some(ActivePairingWindow {
            code: code.clone(),
            expires_at,
            failed_attempts: 0,
            role,
        });
        (code, expires_at)
    }

    pub fn is_open(&self) -> bool {
        let guard = self.window.lock().expect("pairing mutex");
        guard
            .as_ref()
            .is_some_and(|w| Utc::now() <= w.expires_at && w.failed_attempts < 5)
    }

    /// Verifies client pairing proof bound to `code`, `server_nonce`, `client_nonce`, and `brain_cert_sha256`.
    /// On success, closes the pairing window (single-use) and issues fresh device credentials.
    pub fn verify_and_issue(
        &self,
        device_name: &str,
        client_nonce_hex: &str,
        server_nonce_hex: &str,
        brain_cert_sha256: &str,
        client_proof_hex: &str,
    ) -> Result<DeviceCredentials, String> {
        let mut guard = self.window.lock().expect("pairing mutex");
        let win = guard
            .as_mut()
            .ok_or_else(|| "pairing mode is not enabled on brain".to_string())?;
        if Utc::now() > win.expires_at {
            *guard = None;
            return Err("pairing window expired".into());
        }
        if win.failed_attempts >= 5 {
            *guard = None;
            return Err("pairing locked due to repeated invalid attempts".into());
        }

        let expected = compute_pairing_proof(
            &win.code,
            client_nonce_hex,
            server_nonce_hex,
            brain_cert_sha256,
        );
        if !constant_time_hex_eq(&expected, client_proof_hex) {
            win.failed_attempts += 1;
            return Err("invalid pairing proof".into());
        }

        let role = win.role;
        // Single-use: consume the window immediately
        *guard = None;

        let mut raw_key = [0u8; 32];
        rand::rng().fill(&mut raw_key);
        Ok(DeviceCredentials {
            device_id: Uuid::new_v4().to_string(),
            device_name: device_name.to_string(),
            device_key_hex: hex::encode(raw_key),
            brain_cert_sha256: brain_cert_sha256.to_string(),
            paired_at: Utc::now(),
            expires_at: Utc::now() + Duration::days(90),
            role,
        })
    }
}

pub fn random_nonce_hex() -> String {
    let mut buf = [0u8; 16];
    rand::rng().fill(&mut buf);
    hex::encode(buf)
}

pub fn compute_pairing_proof(
    code: &str,
    client_nonce_hex: &str,
    server_nonce_hex: &str,
    brain_cert_sha256: &str,
) -> String {
    let key_material = Sha256::digest(code.as_bytes());
    let msg = format!("{client_nonce_hex}|{server_nonce_hex}|{brain_cert_sha256}");
    compute_hmac_bytes(&key_material, msg.as_bytes())
}

pub fn compute_hmac_hex(key_hex: &str, msg: &str) -> Result<String> {
    let key = hex::decode(key_hex)?;
    Ok(compute_hmac_bytes(&key, msg.as_bytes()))
}

pub fn verify_hmac_hex(key_hex: &str, msg: &str, provided_hex: &str) -> bool {
    match compute_hmac_hex(key_hex, msg) {
        Ok(expected) => constant_time_hex_eq(&expected, provided_hex),
        Err(_) => false,
    }
}

fn compute_hmac_bytes(key: &[u8], msg: &[u8]) -> String {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}

fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    let ab = a.trim().as_bytes();
    let bb = b.trim().as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_is_single_use_and_rate_limited() {
        let mgr = PairingManager::default();
        let (code, _) = mgr.open_window();
        let cn = random_nonce_hex();
        let sn = random_nonce_hex();
        let fp = "abcd1234";
        let proof = compute_pairing_proof(&code, &cn, &sn, fp);

        // Wrong proof rejected
        assert!(
            mgr.verify_and_issue("laptop", &cn, &sn, fp, "0000")
                .is_err()
        );

        // Valid proof succeeds once
        let creds = mgr
            .verify_and_issue("laptop", &cn, &sn, fp, &proof)
            .unwrap();
        assert_eq!(creds.device_name, "laptop");
        assert_eq!(creds.device_key_hex.len(), 64);
        assert!(creds.expires_at > Utc::now());
        assert!(creds.expires_at <= Utc::now() + Duration::days(90));
        assert_eq!(creds.role, DeviceRole::Desktop);

        // Replay rejected (window closed)
        assert!(
            mgr.verify_and_issue("laptop", &cn, &sn, fp, &proof)
                .is_err()
        );

        let (mobile_code, _) = mgr.open_window_for(DeviceRole::Mobile);
        let mobile_proof = compute_pairing_proof(&mobile_code, &cn, &sn, fp);
        let mobile_creds = mgr
            .verify_and_issue("redmi", &cn, &sn, fp, &mobile_proof)
            .unwrap();
        assert_eq!(mobile_creds.role, DeviceRole::Mobile);
    }
}
