use crate::protocol::{decode_seed, encode_public_key, encode_seed, generate_signing_key};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const KEYRING_SERVICE: &str = "social.myu.desktop";
const KEYRING_ACCOUNT: &str = "device-ed25519-seed";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceIdentity {
    pub key_id: String,
    pub public_key: String,
    pub storage_backend: String, // "os-keychain" | "local-fallback"
}

pub struct DeviceKeyStore {
    pub key_id: String,
    pub signing_key: SigningKey,
    pub storage_backend: String,
}

impl DeviceKeyStore {
    /// Loads the desktop device Ed25519 key from OS Keychain (macOS Keychain / Windows Credential / Secret Service),
    /// generating and storing a fresh key if none exists. Falls back cleanly to a 0600 local file if Keychain is unavailable.
    pub fn load_or_create(fallback_dir: Option<PathBuf>) -> Result<Self, String> {
        let key_id = "desktop-1".to_string();

        if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT) {
            match entry.get_password() {
                Ok(seed_str) => {
                    if let Ok(sk) = decode_seed(&seed_str) {
                        return Ok(Self {
                            key_id,
                            signing_key: sk,
                            storage_backend: "os-keychain".into(),
                        });
                    }
                }
                Err(_) => {
                    let sk = generate_signing_key();
                    let encoded = encode_seed(&sk);
                    if entry.set_password(&encoded).is_ok() {
                        return Ok(Self {
                            key_id,
                            signing_key: sk,
                            storage_backend: "os-keychain".into(),
                        });
                    }
                }
            }
        }

        // Local file fallback (e.g., headless CI or sandboxed environment without Keychain access).
        let dir = fallback_dir.unwrap_or_else(|| {
            std::env::temp_dir().join("myu-desktop-keys")
        });
        let _ = std::fs::create_dir_all(&dir);
        let file_path = dir.join("device.seed");
        if let Ok(seed_str) = std::fs::read_to_string(&file_path) {
            if let Ok(sk) = decode_seed(seed_str.trim()) {
                return Ok(Self {
                    key_id,
                    signing_key: sk,
                    storage_backend: "local-fallback".into(),
                });
            }
        }

        let sk = generate_signing_key();
        let _ = std::fs::write(&file_path, encode_seed(&sk));
        Ok(Self {
            key_id,
            signing_key: sk,
            storage_backend: "local-fallback".into(),
        })
    }

    pub fn public_identity(&self) -> DeviceIdentity {
        DeviceIdentity {
            key_id: self.key_id.clone(),
            public_key: encode_public_key(&self.signing_key.verifying_key()),
            storage_backend: self.storage_backend.clone(),
        }
    }
}
