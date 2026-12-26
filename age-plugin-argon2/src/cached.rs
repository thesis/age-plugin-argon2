use std::collections::HashSet;

use age::{DecryptError, EncryptError};
use age_core::format::{FileKey, Stanza};
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::params::Argon2Params;
use crate::recipient::derive_wrapping_key;

const STANZA_TAG: &str = "thesis.co/argon2";

/// Cached key material from a successful Argon2id decryption.
///
/// Contains everything needed to re-encrypt and re-decrypt without
/// running the KDF again. Stored in the OS keychain during a session.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CachedMaterial {
    /// The age FileKey (16 bytes)
    pub file_key: [u8; 16],
    /// The Argon2id-derived wrapping key (32 bytes)
    pub wrapping_key: [u8; 32],
    /// The salt used for key derivation (16 bytes)
    pub salt: [u8; 16],
    /// The Argon2id parameters used
    #[zeroize(skip)]
    pub params: Argon2Params,
}

impl CachedMaterial {
    /// Derives fresh key material from `passphrase` in one Argon2id run: a
    /// random 16-byte salt and file key, and the wrapping key Argon2id
    /// derives from the passphrase, that salt and `params`.
    ///
    /// The result is what [`Argon2idIdentity`](crate::Argon2idIdentity)
    /// captures when it opens a file sealed to it: seal a file with
    /// [`CachedRecipient`] and that file key, and the passphrase opens it
    /// with every identity in this crate. Use it to re-key a file under a
    /// new salt without the two runs that sealing with
    /// [`Argon2idRecipient`](crate::Argon2idRecipient) and unwrapping again
    /// would take.
    ///
    /// Unlike an unwrap, this does not check the passphrase against
    /// anything: it derives material for whatever passphrase it is given.
    ///
    /// Returns `Err` if Argon2id fails, which valid [`Argon2Params`] should
    /// not cause.
    pub fn derive(passphrase: &[u8], params: Argon2Params) -> Result<Self, EncryptError> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut file_key = [0u8; 16];
        OsRng.fill_bytes(&mut file_key);
        let material = Self::derive_with(passphrase, params, salt, file_key);
        file_key.zeroize();
        material
    }

    /// [`Self::derive`] with the salt and file key given, for known-answer
    /// tests.
    pub(crate) fn derive_with(
        passphrase: &[u8],
        params: Argon2Params,
        salt: [u8; 16],
        file_key: [u8; 16],
    ) -> Result<Self, EncryptError> {
        let wrapping_key = derive_wrapping_key(passphrase, &salt, &params)?;
        Ok(Self {
            file_key,
            wrapping_key: *wrapping_key,
            salt,
            params,
        })
    }
}

/// Zero-KDF identity for session reads.
///
/// Returns the cached FileKey directly without any cryptographic operations.
pub struct CachedIdentity {
    file_key: [u8; 16],
}

impl CachedIdentity {
    /// Create a new cached identity from previously captured key material.
    pub fn new(material: &CachedMaterial) -> Self {
        Self {
            file_key: material.file_key,
        }
    }
}

impl Drop for CachedIdentity {
    fn drop(&mut self) {
        self.file_key.zeroize();
    }
}

impl age::Identity for CachedIdentity {
    /// Return the cached FileKey for any matching stanza.
    ///
    /// This intentionally skips body verification: the cached file key was
    /// already authenticated during the initial full-KDF `Argon2idIdentity`
    /// decryption. If the file key is wrong (e.g. corrupted keychain), the
    /// age STREAM layer will detect it via its per-chunk Poly1305 MAC and
    /// return a decryption error — no silent data corruption is possible.
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != STANZA_TAG {
            return None;
        }

        Some(Ok(FileKey::new(Box::new(self.file_key))))
    }
}

/// Zero-KDF recipient for session writes.
///
/// Wraps the FileKey using the cached wrapping key and salt,
/// avoiding any Argon2id computation.
pub struct CachedRecipient {
    wrapping_key: [u8; 32],
    salt: [u8; 16],
    params: Argon2Params,
}

impl CachedRecipient {
    /// Create a new cached recipient from previously captured key material.
    pub fn new(material: &CachedMaterial) -> Self {
        Self {
            wrapping_key: material.wrapping_key,
            salt: material.salt,
            params: material.params,
        }
    }
}

impl Drop for CachedRecipient {
    fn drop(&mut self) {
        self.wrapping_key.zeroize();
        self.salt.zeroize();
    }
}

impl age::Recipient for CachedRecipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        // Wrap FileKey using the cached wrapping key
        let body = age_core::primitives::aead_encrypt(&self.wrapping_key, file_key.expose_secret());

        let stanza = Stanza {
            tag: STANZA_TAG.to_string(),
            args: vec![
                STANDARD_NO_PAD.encode(self.salt),
                self.params.m_cost().to_string(),
                self.params.t_cost().to_string(),
                self.params.p_cost().to_string(),
            ],
            body,
        };

        // Same label pattern as Argon2idRecipient: must be only recipient
        let mut labels = HashSet::new();
        labels.insert(uuid::Uuid::new_v4().to_string());

        Ok((vec![stanza], labels))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Argon2idIdentity;
    use crate::recipient::Argon2idRecipient;
    use age::{Identity, Recipient};

    fn fast_params() -> Argon2Params {
        Argon2Params::new(256, 1, 1).unwrap()
    }

    #[test]
    fn test_cached_identity_returns_key_without_kdf() {
        let material = CachedMaterial {
            file_key: [42u8; 16],
            wrapping_key: [0u8; 32],
            salt: [0u8; 16],
            params: fast_params(),
        };

        let identity = CachedIdentity::new(&material);
        let stanza = Stanza {
            tag: "thesis.co/argon2".to_string(),
            args: vec![], // args not checked by CachedIdentity
            body: vec![], // body not checked by CachedIdentity
        };

        let result = identity.unwrap_stanza(&stanza).unwrap().unwrap();
        assert_eq!(result.expose_secret(), &[42u8; 16]);
    }

    #[test]
    fn test_cached_identity_ignores_wrong_tag() {
        let material = CachedMaterial {
            file_key: [42u8; 16],
            wrapping_key: [0u8; 32],
            salt: [0u8; 16],
            params: fast_params(),
        };

        let identity = CachedIdentity::new(&material);
        let stanza = Stanza {
            tag: "X25519".to_string(),
            args: vec![],
            body: vec![],
        };

        assert!(identity.unwrap_stanza(&stanza).is_none());
    }

    #[test]
    fn test_cached_recipient_produces_valid_stanza() {
        let material = CachedMaterial {
            file_key: [42u8; 16],
            wrapping_key: [99u8; 32],
            salt: [1u8; 16],
            params: fast_params(),
        };

        let recipient = CachedRecipient::new(&material);
        let file_key = FileKey::new(Box::new([42u8; 16]));

        let (stanzas, labels) = recipient.wrap_file_key(&file_key).unwrap();
        assert_eq!(stanzas.len(), 1);
        assert_eq!(stanzas[0].tag, "thesis.co/argon2");
        assert_eq!(stanzas[0].args.len(), 4);
        assert_eq!(stanzas[0].body.len(), 32);
        assert_eq!(labels.len(), 1);
    }

    #[test]
    fn test_cached_material_serde_roundtrip() {
        let material = CachedMaterial {
            file_key: [42u8; 16],
            wrapping_key: [99u8; 32],
            salt: [1u8; 16],
            params: fast_params(),
        };

        let json = serde_json::to_string(&material).expect("serialize");
        let restored: CachedMaterial = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(restored.file_key, material.file_key);
        assert_eq!(restored.wrapping_key, material.wrapping_key);
        assert_eq!(restored.salt, material.salt);
        assert_eq!(restored.params, material.params);
    }

    #[test]
    fn test_cached_material_serde_rejects_invalid_params() {
        // Valid material but with p_cost=0 should fail deserialization
        let json = r#"{"file_key":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"wrapping_key":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"salt":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"params":{"m_cost":256,"t_cost":1,"p_cost":0}}"#;
        assert!(serde_json::from_str::<CachedMaterial>(json).is_err());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A file sealed to derived material opens with the passphrase, and the
    /// identity captures that same material.
    #[test]
    fn test_derived_material_opens_with_the_passphrase() {
        let passphrase = b"test-password";
        let material = CachedMaterial::derive(passphrase, fast_params()).unwrap();

        let file_key = FileKey::new(Box::new(material.file_key));
        let (stanzas, _) = CachedRecipient::new(&material)
            .wrap_file_key(&file_key)
            .unwrap();
        let identity = Argon2idIdentity::new(passphrase);
        let opened = identity.unwrap_stanza(&stanzas[0]).unwrap().unwrap();
        assert_eq!(opened.expose_secret(), &material.file_key);

        let captured = identity.captured_material().unwrap();
        assert_eq!(captured.file_key, material.file_key);
        assert_eq!(captured.wrapping_key, material.wrapping_key);
        assert_eq!(captured.salt, material.salt);
        assert_eq!(captured.params, material.params);

        // Another passphrase opens nothing.
        let other = Argon2idIdentity::new(b"other-password");
        assert!(matches!(
            other.unwrap_stanza(&stanzas[0]),
            Some(Err(DecryptError::KeyDecryptionFailed))
        ));
    }

    /// A whole age file, payload included, opens through `age::decrypt`.
    #[test]
    fn test_derived_material_seals_a_file_age_opens() {
        let passphrase = b"test-password";
        let material = CachedMaterial::derive(passphrase, fast_params()).unwrap();
        let plaintext = b"sealed to derived material";
        let file = crate::encrypt_with_file_key(
            &material.file_key,
            &CachedRecipient::new(&material),
            plaintext,
        )
        .unwrap();
        let opened = age::decrypt(&Argon2idIdentity::new(passphrase), &file).unwrap();
        assert_eq!(opened, plaintext);
    }

    /// Each call draws its own salt and file key.
    #[test]
    fn test_derive_draws_a_new_salt_and_file_key() {
        let a = CachedMaterial::derive(b"test-password", fast_params()).unwrap();
        let b = CachedMaterial::derive(b"test-password", fast_params()).unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.file_key, b.file_key);
        assert_ne!(a.wrapping_key, b.wrapping_key);
    }

    /// One Argon2id run, where sealing with `Argon2idRecipient` and
    /// unwrapping to capture the material takes two.
    #[test]
    fn test_derive_runs_argon2id_once() {
        use crate::recipient::ARGON2_RUNS;
        ARGON2_RUNS.with(|runs| runs.set(0));
        CachedMaterial::derive(b"test-password", fast_params()).unwrap();
        assert_eq!(ARGON2_RUNS.with(|runs| runs.get()), 1);

        ARGON2_RUNS.with(|runs| runs.set(0));
        let (stanzas, _) = Argon2idRecipient::new(b"test-password", fast_params())
            .wrap_file_key(&FileKey::new(Box::new([0u8; 16])))
            .unwrap();
        let identity = Argon2idIdentity::new(b"test-password");
        identity.unwrap_stanza(&stanzas[0]).unwrap().unwrap();
        assert_eq!(ARGON2_RUNS.with(|runs| runs.get()), 2);
    }

    /// Known answer: Argon2id v0x13 of "test-vector-password" under the
    /// salt 0x5a * 16 at m = 8 KiB, t = 1, p = 1, and the stanza it seals
    /// the file key 0x6b * 16 in. The bytes are kin's `metadata-file.json`
    /// vector (`test-parameters`), which kin's checker recomputes with an
    /// Argon2id of its own.
    #[test]
    fn test_derive_known_answer() {
        let material = CachedMaterial::derive_with(
            b"test-vector-password",
            Argon2Params::new(8, 1, 1).unwrap(),
            [0x5a; 16],
            [0x6b; 16],
        )
        .unwrap();
        assert_eq!(
            hex(&material.wrapping_key),
            "af86d2e3ac1f72c65e162231de24d3469becedb8c4eafaf19973a1a696eb1a3f"
        );
        let (stanzas, _) = CachedRecipient::new(&material)
            .wrap_file_key(&FileKey::new(Box::new(material.file_key)))
            .unwrap();
        assert_eq!(stanzas[0].args, ["WlpaWlpaWlpaWlpaWlpaWg", "8", "1", "1"]);
        assert_eq!(
            hex(&stanzas[0].body),
            "dd1b243056beb659112b3cf5759252e7681abde63c4e74d67b68d31e0346cc8b"
        );
    }

    #[test]
    fn test_cached_roundtrip_with_real_material() {
        // Full roundtrip: encrypt with KDF → capture material → decrypt with cached
        let passphrase = b"test-password";
        let params = fast_params();

        // Step 1: Encrypt with full KDF
        let recipient = Argon2idRecipient::new(passphrase, params);
        let original_key = FileKey::new(Box::new([42u8; 16]));
        let (stanzas, _) = recipient.wrap_file_key(&original_key).unwrap();

        // Step 2: Decrypt with full KDF and capture material
        let identity = Argon2idIdentity::new(passphrase);
        let decrypted = identity.unwrap_stanza(&stanzas[0]).unwrap().unwrap();
        assert_eq!(decrypted.expose_secret(), &[42u8; 16]);

        let material = identity.captured_material().unwrap();

        // Step 3: Re-encrypt with cached recipient
        let cached_recipient = CachedRecipient::new(&material);
        let rekey = FileKey::new(Box::new(material.file_key));
        let (new_stanzas, _) = cached_recipient.wrap_file_key(&rekey).unwrap();

        // Step 4: Decrypt with cached identity
        let cached_identity = CachedIdentity::new(&material);
        let result = cached_identity
            .unwrap_stanza(&new_stanzas[0])
            .unwrap()
            .unwrap();
        assert_eq!(result.expose_secret(), &[42u8; 16]);

        // Step 5: Also verify Argon2idIdentity can decrypt the cached stanza
        let full_identity = Argon2idIdentity::new(passphrase);
        let result2 = full_identity
            .unwrap_stanza(&new_stanzas[0])
            .unwrap()
            .unwrap();
        assert_eq!(result2.expose_secret(), &[42u8; 16]);
    }
}
