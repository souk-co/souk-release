//! RFC 9180 HPKE sealing, AES-256-GCM envelope storage, RAM-only `EphemeralVaultKey`
//! (`ZeroizeOnDrop`), and Intel TDX quote / `RTMR3` report-data binding for `souk-core`.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

type Kem = X25519HkdfSha256;
type Kdf = HkdfSha256;
type HpkeAead = ChaCha20Poly1305;

pub const HPKE_SUITE_LABEL: &str = "DHKEM(X25519,HKDF-SHA256)-HKDF-SHA256-ChaCha20Poly1305";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid HPKE public or private key bytes")]
    InvalidKey,
    #[error("HPKE seal failed")]
    HpkeSeal,
    #[error("HPKE open failed (ciphertext tampered, wrong room AAD, or wrong enclave key)")]
    HpkeOpen,
    #[error("AEAD envelope encryption/decryption failed")]
    EnvelopeAead,
    #[error("malformed base64 or ciphertext frame")]
    MalformedEncoding,
    #[error("ephemeral room vault key is absent (destroyed or wrong lifecycle)")]
    MissingEphemeralKey,
}

/// RFC 9180 HPKE keypair held inside the Enclave TCB (`ZeroizeOnDrop` on private bytes).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EnclaveSealingKey {
    sk_bytes: [u8; 32],
    #[zeroize(skip)]
    pk_bytes: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedHpkeBox {
    pub enc_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdxReportBinding {
    pub compose_hash_hex: String,
    pub sealing_pubkey_b64: String,
    /// Lower 32 bytes (64 hex chars) + 32 zero bytes = 64-byte TDX `report_data`.
    pub report_data_hex: String,
}

impl EnclaveSealingKey {
    pub fn generate() -> Self {
        let (sk, pk) = Kem::gen_keypair(&mut OsRng);
        let mut sk_bytes = [0u8; 32];
        let mut pk_bytes = [0u8; 32];
        sk_bytes.copy_from_slice(&sk.to_bytes());
        pk_bytes.copy_from_slice(&pk.to_bytes());
        Self { sk_bytes, pk_bytes }
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (sk, pk) = Kem::derive_keypair(seed);
        let mut sk_bytes = [0u8; 32];
        let mut pk_bytes = [0u8; 32];
        sk_bytes.copy_from_slice(&sk.to_bytes());
        pk_bytes.copy_from_slice(&pk.to_bytes());
        Self { sk_bytes, pk_bytes }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.pk_bytes
    }

    pub fn public_key_b64(&self) -> String {
        B64.encode(self.pk_bytes)
    }

    /// Deterministically binds this Enclave's HPKE public key and measured `compose_hash`
    /// into the 64-byte Intel TDX `report_data` field verified by `dcap-qvl`.
    pub fn tdx_report_binding(&self, compose_hash_hex: &str) -> TdxReportBinding {
        let mut hasher = Sha256::new();
        hasher.update(b"souk-core:tdx-report-data:v1:");
        hasher.update(self.pk_bytes);
        hasher.update(b":");
        hasher.update(compose_hash_hex.as_bytes());
        let digest = hasher.finalize();
        let mut report_data = [0u8; 64];
        report_data[..32].copy_from_slice(&digest);
        TdxReportBinding {
            compose_hash_hex: compose_hash_hex.to_owned(),
            sealing_pubkey_b64: self.public_key_b64(),
            report_data_hex: hex::encode(report_data),
        }
    }

    pub fn open(
        &self,
        sealed: &SealedHpkeBox,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&self.sk_bytes)
            .map_err(|_| CryptoError::InvalidKey)?;
        let enc_raw = B64
            .decode(&sealed.enc_b64)
            .map_err(|_| CryptoError::MalformedEncoding)?;
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&enc_raw)
            .map_err(|_| CryptoError::MalformedEncoding)?;
        let ct = B64
            .decode(&sealed.ciphertext_b64)
            .map_err(|_| CryptoError::MalformedEncoding)?;
        hpke::single_shot_open::<HpkeAead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, info, &ct, aad)
            .map_err(|_| CryptoError::HpkeOpen)
    }
}

/// Client-side RFC 9180 HPKE single-shot seal to an Enclave's attested public key.
pub fn hpke_seal_to_enclave(
    enclave_pubkey_b64: &str,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<SealedHpkeBox, CryptoError> {
    let pk_raw = B64
        .decode(enclave_pubkey_b64)
        .map_err(|_| CryptoError::MalformedEncoding)?;
    let pk =
        <Kem as hpke::Kem>::PublicKey::from_bytes(&pk_raw).map_err(|_| CryptoError::InvalidKey)?;
    let (enc, ct) = hpke::single_shot_seal::<HpkeAead, Kdf, Kem, _>(
        &OpModeS::Base,
        &pk,
        info,
        plaintext,
        aad,
        &mut OsRng,
    )
    .map_err(|_| CryptoError::HpkeSeal)?;
    Ok(SealedHpkeBox {
        enc_b64: B64.encode(enc.to_bytes()),
        ciphertext_b64: B64.encode(ct),
    })
}

/// Per-room AES-256-GCM symmetric envelope key.
/// For `ephemeral = true` rooms, instances live strictly in RAM (`EphemeralKeyRing`) and
/// are zeroized on room teardown or host exit without ever touching disk or KMS backups.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RoomEnvelopeKey {
    key: [u8; 32],
}

impl RoomEnvelopeKey {
    pub fn random_ephemeral() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self { key }
    }

    pub fn derive_persistent(master_secret: &[u8; 32], souk_id: &str) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"souk-core:persistent-room:v1"), master_secret);
        let mut key = [0u8; 32];
        hk.expand(souk_id.as_bytes(), &mut key)
            .expect("32-byte HKDF output length is always valid");
        Self { key }
    }

    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| CryptoError::InvalidKey)?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                aes_gcm::aead::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::EnvelopeAead)?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, aad: &[u8], frame: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if frame.len() < 12 + 16 {
            return Err(CryptoError::MalformedEncoding);
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| CryptoError::InvalidKey)?;
        let (nonce_bytes, ct) = frame.split_at(12);
        cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                aes_gcm::aead::Payload { msg: ct, aad },
            )
            .map_err(|_| CryptoError::EnvelopeAead)
    }
}

/// Manages persistent room keys (derived via HKDF from dstack/enclave root key) alongside
/// RAM-only `EPHEMERAL = true` room keys that are cryptographically destroyed on room close.
pub struct VaultKeyRing {
    master_secret: [u8; 32],
    ephemeral_rooms: BTreeMap<String, RoomEnvelopeKey>,
}

impl Drop for VaultKeyRing {
    fn drop(&mut self) {
        self.master_secret.zeroize();
        self.ephemeral_rooms.clear();
    }
}

impl VaultKeyRing {
    pub fn new(master_secret: [u8; 32]) -> Self {
        Self {
            master_secret,
            ephemeral_rooms: BTreeMap::new(),
        }
    }

    pub fn register_ephemeral_room(&mut self, souk_id: &str) {
        self.ephemeral_rooms
            .insert(souk_id.to_owned(), RoomEnvelopeKey::random_ephemeral());
    }

    /// Cryptographically shreds an ephemeral room's RAM-only key (`ZeroizeOnDrop`).
    /// Even if ciphertext remained in RAM/swap, it becomes permanently unrecoverable.
    pub fn destroy_ephemeral_room(&mut self, souk_id: &str) -> bool {
        self.ephemeral_rooms.remove(souk_id).is_some()
    }

    pub fn seal_room_blob(
        &self,
        souk_id: &str,
        ephemeral: bool,
        context_aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if ephemeral {
            let key = self
                .ephemeral_rooms
                .get(souk_id)
                .ok_or(CryptoError::MissingEphemeralKey)?;
            key.encrypt(context_aad, plaintext)
        } else {
            let key = RoomEnvelopeKey::derive_persistent(&self.master_secret, souk_id);
            key.encrypt(context_aad, plaintext)
        }
    }

    pub fn open_room_blob(
        &self,
        souk_id: &str,
        ephemeral: bool,
        context_aad: &[u8],
        frame: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        if ephemeral {
            let key = self
                .ephemeral_rooms
                .get(souk_id)
                .ok_or(CryptoError::MissingEphemeralKey)?;
            key.decrypt(context_aad, frame)
        } else {
            let key = RoomEnvelopeKey::derive_persistent(&self.master_secret, souk_id);
            key.decrypt(context_aad, frame)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_round_trip_and_aad_binding() {
        let enclave = EnclaveSealingKey::generate();
        let pub_b64 = enclave.public_key_b64();
        let info = b"souk-tool-key:v1";
        let aad = b"room:bbb54bde:claude-code";
        let secret = b"pool-entry-1\npool-entry-2";

        let boxed = hpke_seal_to_enclave(&pub_b64, info, aad, secret).unwrap();
        let opened = enclave.open(&boxed, info, aad).unwrap();
        assert_eq!(opened, secret);

        // Wrong room AAD must fail closed.
        assert!(
            enclave
                .open(&boxed, info, b"room:other:claude-code")
                .is_err()
        );
    }

    #[test]
    fn ephemeral_room_key_shredding_makes_ciphertext_unrecoverable() {
        let mut ring = VaultKeyRing::new([7u8; 32]);
        ring.register_ephemeral_room("eph-1");
        let ct = ring
            .seal_room_blob("eph-1", true, b"strategy.parquet", b"proprietary-weights")
            .unwrap();
        assert_eq!(
            ring.open_room_blob("eph-1", true, b"strategy.parquet", &ct)
                .unwrap(),
            b"proprietary-weights"
        );

        // Even a new host with the SAME persistent master_secret cannot decrypt an ephemeral room!
        let restarted = VaultKeyRing::new([7u8; 32]);
        assert!(
            restarted
                .open_room_blob("eph-1", true, b"strategy.parquet", &ct)
                .is_err()
        );

        // Explicit room destruction shreds the RAM key immediately.
        assert!(ring.destroy_ephemeral_room("eph-1"));
        assert!(
            ring.open_room_blob("eph-1", true, b"strategy.parquet", &ct)
                .is_err()
        );
    }

    #[test]
    fn tdx_report_data_binds_pubkey_and_compose_hash() {
        let enclave = EnclaveSealingKey::from_seed(&[42u8; 32]);
        let b1 = enclave.tdx_report_binding("6e403520");
        let b2 = enclave.tdx_report_binding("1c0700f2");
        assert_eq!(b1.report_data_hex.len(), 128);
        assert_ne!(b1.report_data_hex, b2.report_data_hex);
        assert!(b1.report_data_hex.ends_with(&"0".repeat(64)));
    }
}
