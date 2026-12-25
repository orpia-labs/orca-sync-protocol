use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU32;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};
use aws_lc_rs::pbkdf2;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::dto::{KdfSlot, VaultEnvelope, VaultPayload};
use crate::{MIN_PASSPHRASE_CHARS, PBKDF2_ITERATIONS};

const ENVELOPE_VERSION: u32 = 1;
const PAYLOAD_SCHEMA_VERSION: u32 = 1;
const CIPHER_NAME: &str = "aes-256-gcm";
const KDF_PASSPHRASE: &str = "pbkdf2-hmac-sha256";
const KDF_RECOVERY: &str = "hkdf-sha256";
const HKDF_RECOVERY_INFO: &[u8] = b"orca-vault-recovery-v1";
const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;

const DEK_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const RECOVERY_SECRET_LEN: usize = 16;
const RECOVERY_CHECKSUM_LEN: usize = 2;
const RECOVERY_RAW_LEN: usize = RECOVERY_SECRET_LEN + RECOVERY_CHECKSUM_LEN;
const RECOVERY_ENCODED_LEN: usize = 30;
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub struct RecoveryKey([u8; RECOVERY_SECRET_LEN]);

impl RecoveryKey {
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let mut bytes = [0u8; RECOVERY_SECRET_LEN];
        rng.fill(&mut bytes)
            .map_err(|_| "Failed to generate recovery key".to_string())?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; RECOVERY_SECRET_LEN]) -> Self {
        Self(bytes)
    }

    pub fn format(&self) -> String {
        let digest = Sha256::digest(self.0);
        let mut combined = Zeroizing::new([0u8; RECOVERY_RAW_LEN]);
        combined[..RECOVERY_SECRET_LEN].copy_from_slice(&self.0);
        combined[RECOVERY_SECRET_LEN..].copy_from_slice(&digest[..RECOVERY_CHECKSUM_LEN]);

        let encoded = encode_crockford_base32_padded(&*combined, RECOVERY_ENCODED_LEN);
        let mut out = String::with_capacity(4 + 6 * 6);
        out.push_str("ORCA");
        for chunk in encoded.as_bytes().chunks(5) {
            out.push('-');
            out.push_str(std::str::from_utf8(chunk).expect("crockford ascii"));
        }
        out
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        let mut cleaned = Zeroizing::new(String::with_capacity(input.len()));
        for ch in input.chars() {
            if ch == '-' || ch.is_whitespace() {
                continue;
            }
            if !ch.is_ascii() {
                return Err("Invalid recovery key format".to_string());
            }
            cleaned.push(ch.to_ascii_uppercase());
        }

        let body = cleaned.strip_prefix("ORCA").unwrap_or(cleaned.as_str());
        if body.len() != RECOVERY_ENCODED_LEN {
            return Err("Invalid recovery key length".to_string());
        }

        let combined = decode_crockford_base32_exact(body)?;
        let secret: &[u8; RECOVERY_SECRET_LEN] = combined[..RECOVERY_SECRET_LEN]
            .try_into()
            .expect("fixed recovery length");
        let checksum = &combined[RECOVERY_SECRET_LEN..];
        let expected = Sha256::digest(secret);
        if !bool::from(checksum.ct_eq(&expected[..RECOVERY_CHECKSUM_LEN])) {
            return Err("Invalid recovery key checksum".to_string());
        }

        Ok(Self(*secret))
    }

    pub fn as_bytes(&self) -> &[u8; RECOVERY_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey([REDACTED])")
    }
}

impl PartialEq for RecoveryKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for RecoveryKey {}

impl Drop for RecoveryKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[doc(hidden)]
pub struct DeterministicVaultParams<'a> {
    pub user_id: &'a str,
    pub vault_version: u64,
    pub passphrase: &'a str,
    pub iterations: u32,
    pub recovery_secret: [u8; RECOVERY_SECRET_LEN],
    pub dek: [u8; DEK_LEN],
    pub payload_nonce: [u8; NONCE_LEN],
    pub passphrase_salt: [u8; SALT_LEN],
    pub passphrase_nonce: [u8; NONCE_LEN],
    pub recovery_salt: [u8; SALT_LEN],
    pub recovery_nonce: [u8; NONCE_LEN],
    pub now_ms: i64,
}

#[doc(hidden)]
pub fn seal_with_fixed_params(
    params: &DeterministicVaultParams<'_>,
    payload: &VaultPayload,
) -> Result<VaultEnvelope, String> {
    validate_user_id(params.user_id)?;
    validate_passphrase(params.passphrase)?;
    validate_iterations(params.iterations)?;
    validate_payload_schema(payload)?;

    let recovery_key = RecoveryKey::from_bytes(params.recovery_secret);
    let (payload_nonce_b64, payload_ciphertext_b64) = encrypt_payload(
        params.user_id,
        params.vault_version,
        &params.dek,
        &params.payload_nonce,
        payload,
    )?;
    let passphrase_slot = build_passphrase_slot(
        params.user_id,
        params.passphrase,
        params.iterations,
        &params.passphrase_salt,
        &params.passphrase_nonce,
        &params.dek,
    )?;
    let recovery_slot = build_recovery_slot(
        params.user_id,
        &recovery_key,
        &params.recovery_salt,
        &params.recovery_nonce,
        &params.dek,
    )?;

    Ok(VaultEnvelope {
        envelope_version: ENVELOPE_VERSION,
        vault_version: params.vault_version,
        cipher: CIPHER_NAME.to_string(),
        payload_nonce_b64,
        payload_ciphertext_b64,
        passphrase_slot,
        recovery_slot,
        updated_at_ms: params.now_ms,
    })
}

pub fn create_vault_envelope(
    user_id: &str,
    passphrase: &str,
    payload: &VaultPayload,
    now_ms: i64,
) -> Result<(VaultEnvelope, Zeroizing<[u8; DEK_LEN]>, RecoveryKey), String> {
    validate_user_id(user_id)?;
    validate_passphrase(passphrase)?;
    validate_payload_schema(payload)?;

    let rng = SystemRandom::new();
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    rng.fill(&mut *dek)
        .map_err(|_| "Failed to generate vault key".to_string())?;
    let recovery_key = RecoveryKey::generate()?;

    let payload_nonce: [u8; NONCE_LEN] = random_array(&rng)?;
    let passphrase_salt: [u8; SALT_LEN] = random_array(&rng)?;
    let passphrase_nonce: [u8; NONCE_LEN] = random_array(&rng)?;
    let recovery_salt: [u8; SALT_LEN] = random_array(&rng)?;
    let recovery_nonce: [u8; NONCE_LEN] = random_array(&rng)?;

    let vault_version = 1u64;
    let (payload_nonce_b64, payload_ciphertext_b64) =
        encrypt_payload(user_id, vault_version, &dek, &payload_nonce, payload)?;
    let passphrase_slot = build_passphrase_slot(
        user_id,
        passphrase,
        PBKDF2_ITERATIONS,
        &passphrase_salt,
        &passphrase_nonce,
        &dek,
    )?;
    let recovery_slot = build_recovery_slot(
        user_id,
        &recovery_key,
        &recovery_salt,
        &recovery_nonce,
        &dek,
    )?;

    let envelope = VaultEnvelope {
        envelope_version: ENVELOPE_VERSION,
        vault_version,
        cipher: CIPHER_NAME.to_string(),
        payload_nonce_b64,
        payload_ciphertext_b64,
        passphrase_slot,
        recovery_slot,
        updated_at_ms: now_ms,
    };

    Ok((envelope, dek, recovery_key))
}

pub fn unlock_with_passphrase(
    user_id: &str,
    envelope: &VaultEnvelope,
    passphrase: &str,
) -> Result<(Zeroizing<[u8; DEK_LEN]>, VaultPayload), String> {
    validate_user_id(user_id)?;
    validate_passphrase(passphrase)?;
    validate_envelope_header(envelope)?;

    let slot = &envelope.passphrase_slot;
    if slot.kdf != KDF_PASSPHRASE {
        return Err("Unsupported passphrase KDF".to_string());
    }
    let iterations = slot
        .iterations
        .ok_or_else(|| "Missing PBKDF2 iteration count".to_string())?;
    validate_iterations(iterations)?;

    let salt: [u8; SALT_LEN] = decode_fixed_b64(&slot.salt_b64, "Invalid KDF salt")?;
    let nonce: [u8; NONCE_LEN] = decode_fixed_b64(&slot.nonce_b64, "Invalid KDF nonce")?;
    let wrapped = decode_b64(&slot.wrapped_dek_b64, "Invalid wrapped vault key")?;
    if wrapped.len() != DEK_LEN + TAG_LEN {
        return Err("Invalid wrapped vault key length".to_string());
    }

    let kek = derive_passphrase_kek(passphrase, &salt, iterations)?;
    let aad = wrap_aad(user_id, "passphrase");
    let raw_dek = aes_gcm_open(&kek, &nonce, aad.as_bytes(), &wrapped)
        .map_err(|_| "Failed to unlock vault with passphrase".to_string())?;
    let dek = bytes_to_dek(&raw_dek)?;
    let payload = decrypt_payload_with_dek(user_id, &dek, envelope)?;
    Ok((dek, payload))
}

pub fn unlock_with_recovery_key(
    user_id: &str,
    envelope: &VaultEnvelope,
    recovery_key: &RecoveryKey,
) -> Result<(Zeroizing<[u8; DEK_LEN]>, VaultPayload), String> {
    validate_user_id(user_id)?;
    validate_envelope_header(envelope)?;

    let slot = &envelope.recovery_slot;
    if slot.kdf != KDF_RECOVERY {
        return Err("Unsupported recovery KDF".to_string());
    }

    let salt: [u8; SALT_LEN] = decode_fixed_b64(&slot.salt_b64, "Invalid recovery salt")?;
    let nonce: [u8; NONCE_LEN] = decode_fixed_b64(&slot.nonce_b64, "Invalid recovery nonce")?;
    let wrapped = decode_b64(&slot.wrapped_dek_b64, "Invalid wrapped vault key")?;
    if wrapped.len() != DEK_LEN + TAG_LEN {
        return Err("Invalid wrapped vault key length".to_string());
    }

    let kek = derive_recovery_kek(recovery_key, &salt)?;
    let aad = wrap_aad(user_id, "recovery");
    let raw_dek = aes_gcm_open(&kek, &nonce, aad.as_bytes(), &wrapped)
        .map_err(|_| "Failed to unlock vault with recovery key".to_string())?;
    let dek = bytes_to_dek(&raw_dek)?;
    let payload = decrypt_payload_with_dek(user_id, &dek, envelope)?;
    Ok((dek, payload))
}

pub fn seal_payload_with_dek(
    user_id: &str,
    vault_version: u64,
    dek: &[u8; DEK_LEN],
    prev_envelope: &VaultEnvelope,
    payload: &VaultPayload,
    now_ms: i64,
) -> Result<VaultEnvelope, String> {
    validate_user_id(user_id)?;
    validate_envelope_header(prev_envelope)?;
    validate_payload_schema(payload)?;

    let rng = SystemRandom::new();
    let payload_nonce: [u8; NONCE_LEN] = random_array(&rng)?;
    let (payload_nonce_b64, payload_ciphertext_b64) =
        encrypt_payload(user_id, vault_version, dek, &payload_nonce, payload)?;

    Ok(VaultEnvelope {
        envelope_version: ENVELOPE_VERSION,
        vault_version,
        cipher: CIPHER_NAME.to_string(),
        payload_nonce_b64,
        payload_ciphertext_b64,
        passphrase_slot: prev_envelope.passphrase_slot.clone(),
        recovery_slot: prev_envelope.recovery_slot.clone(),
        updated_at_ms: now_ms,
    })
}

pub fn decrypt_payload_with_dek(
    user_id: &str,
    dek: &[u8; DEK_LEN],
    envelope: &VaultEnvelope,
) -> Result<VaultPayload, String> {
    validate_user_id(user_id)?;
    validate_envelope_header(envelope)?;

    let nonce: [u8; NONCE_LEN] =
        decode_fixed_b64(&envelope.payload_nonce_b64, "Invalid payload nonce")?;
    let ciphertext = decode_b64(
        &envelope.payload_ciphertext_b64,
        "Invalid payload ciphertext",
    )?;
    let aad = payload_aad(user_id, envelope.vault_version);
    let plaintext = aes_gcm_open(dek, &nonce, aad.as_bytes(), &ciphertext)
        .map_err(|_| "Vault payload decryption failed".to_string())?;
    let payload: VaultPayload = serde_json::from_slice(&plaintext)
        .map_err(|_| "Vault payload JSON is invalid".to_string())?;
    validate_payload_schema(&payload)?;
    Ok(payload)
}

pub fn rewrap_passphrase_slot(
    user_id: &str,
    dek: &[u8; DEK_LEN],
    envelope: &VaultEnvelope,
    new_passphrase: &str,
    rotate_recovery: bool,
    now_ms: i64,
) -> Result<(VaultEnvelope, Option<RecoveryKey>), String> {
    validate_user_id(user_id)?;
    validate_passphrase(new_passphrase)?;
    validate_envelope_header(envelope)?;

    let payload = decrypt_payload_with_dek(user_id, dek, envelope)?;
    let next_version = envelope
        .vault_version
        .checked_add(1)
        .ok_or_else(|| "Vault version overflow".to_string())?;

    let rng = SystemRandom::new();
    let payload_nonce: [u8; NONCE_LEN] = random_array(&rng)?;
    let (payload_nonce_b64, payload_ciphertext_b64) =
        encrypt_payload(user_id, next_version, dek, &payload_nonce, &payload)?;

    let passphrase_salt: [u8; SALT_LEN] = random_array(&rng)?;
    let passphrase_nonce: [u8; NONCE_LEN] = random_array(&rng)?;
    let passphrase_slot = build_passphrase_slot(
        user_id,
        new_passphrase,
        PBKDF2_ITERATIONS,
        &passphrase_salt,
        &passphrase_nonce,
        dek,
    )?;

    let (recovery_slot, new_recovery) = if rotate_recovery {
        let key = RecoveryKey::generate()?;
        let recovery_salt: [u8; SALT_LEN] = random_array(&rng)?;
        let recovery_nonce: [u8; NONCE_LEN] = random_array(&rng)?;
        let slot = build_recovery_slot(user_id, &key, &recovery_salt, &recovery_nonce, dek)?;
        (slot, Some(key))
    } else {
        (envelope.recovery_slot.clone(), None)
    };

    Ok((
        VaultEnvelope {
            envelope_version: ENVELOPE_VERSION,
            vault_version: next_version,
            cipher: CIPHER_NAME.to_string(),
            payload_nonce_b64,
            payload_ciphertext_b64,
            passphrase_slot,
            recovery_slot,
            updated_at_ms: now_ms,
        },
        new_recovery,
    ))
}

pub fn merge_vault_payloads(local: &VaultPayload, remote: &VaultPayload) -> VaultPayload {
    let mut merged_entries: BTreeMap<String, crate::dto::VaultEntry> = BTreeMap::new();

    for entry in &local.entries {
        match merged_entries.get(&entry.id) {
            Some(existing) if existing.updated_at_ms > entry.updated_at_ms => {}
            _ => {
                merged_entries.insert(entry.id.clone(), entry.clone());
            }
        }
    }
    for entry in &remote.entries {
        match merged_entries.get(&entry.id) {
            Some(existing) if entry.updated_at_ms < existing.updated_at_ms => {}
            _ => {
                merged_entries.insert(entry.id.clone(), entry.clone());
            }
        }
    }

    let (active_entry_id, active_entry_updated_at_ms) =
        if remote.active_entry_updated_at_ms >= local.active_entry_updated_at_ms {
            (
                remote.active_entry_id.clone(),
                remote.active_entry_updated_at_ms,
            )
        } else {
            (
                local.active_entry_id.clone(),
                local.active_entry_updated_at_ms,
            )
        };

    VaultPayload {
        schema_version: local.schema_version.max(remote.schema_version),
        active_entry_id,
        active_entry_updated_at_ms,
        entries: merged_entries.into_values().collect(),
    }
}

fn validate_user_id(user_id: &str) -> Result<(), String> {
    if user_id.trim().is_empty() {
        return Err("Vault user identifier must not be empty".to_string());
    }
    Ok(())
}

fn validate_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(format!(
            "Vault passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"
        ));
    }
    if passphrase.chars().all(char::is_whitespace) {
        return Err("Vault passphrase must not be whitespace-only".to_string());
    }
    Ok(())
}

fn validate_iterations(iterations: u32) -> Result<(), String> {
    if !(PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations) {
        return Err("Unsupported PBKDF2 iteration count".to_string());
    }
    Ok(())
}

fn validate_envelope_header(envelope: &VaultEnvelope) -> Result<(), String> {
    if envelope.envelope_version != ENVELOPE_VERSION {
        return Err("Unsupported vault envelope version".to_string());
    }
    if envelope.cipher != CIPHER_NAME {
        return Err("Unsupported vault cipher".to_string());
    }
    Ok(())
}

fn validate_payload_schema(payload: &VaultPayload) -> Result<(), String> {
    if payload.schema_version != PAYLOAD_SCHEMA_VERSION {
        return Err("Unsupported vault payload schema version".to_string());
    }
    Ok(())
}

fn payload_aad(user_id: &str, vault_version: u64) -> String {
    format!("orca-vault:v1:{user_id}:{vault_version}")
}

fn wrap_aad(user_id: &str, slot: &str) -> String {
    format!("orca-vault-wrap:v1:{user_id}:{slot}")
}

fn derive_passphrase_kek(
    passphrase: &str,
    salt: &[u8; SALT_LEN],
    iterations: u32,
) -> Result<Zeroizing<[u8; DEK_LEN]>, String> {
    let nz_iters = NonZeroU32::new(iterations)
        .ok_or_else(|| "PBKDF2 iteration count must be positive".to_string())?;
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        nz_iters,
        salt,
        passphrase.as_bytes(),
        &mut *kek,
    );
    Ok(kek)
}

fn derive_recovery_kek(
    recovery_key: &RecoveryKey,
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; DEK_LEN]>, String> {
    let prk = Salt::new(HKDF_SHA256, salt).extract(recovery_key.as_bytes());
    let okm = prk
        .expand(&[HKDF_RECOVERY_INFO], HKDF_SHA256)
        .map_err(|_| "Failed to derive recovery key".to_string())?;
    let mut kek = Zeroizing::new([0u8; DEK_LEN]);
    okm.fill(&mut *kek)
        .map_err(|_| "Failed to derive recovery key".to_string())?;
    Ok(kek)
}

fn build_passphrase_slot(
    user_id: &str,
    passphrase: &str,
    iterations: u32,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    dek: &[u8; DEK_LEN],
) -> Result<KdfSlot, String> {
    let kek = derive_passphrase_kek(passphrase, salt, iterations)?;
    let aad = wrap_aad(user_id, "passphrase");
    let wrapped = aes_gcm_seal(&kek, nonce, aad.as_bytes(), dek)?;
    Ok(KdfSlot {
        kdf: KDF_PASSPHRASE.to_string(),
        iterations: Some(iterations),
        salt_b64: URL_SAFE_NO_PAD.encode(salt),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
        wrapped_dek_b64: URL_SAFE_NO_PAD.encode(&wrapped),
    })
}

fn build_recovery_slot(
    user_id: &str,
    recovery_key: &RecoveryKey,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    dek: &[u8; DEK_LEN],
) -> Result<KdfSlot, String> {
    let kek = derive_recovery_kek(recovery_key, salt)?;
    let aad = wrap_aad(user_id, "recovery");
    let wrapped = aes_gcm_seal(&kek, nonce, aad.as_bytes(), dek)?;
    Ok(KdfSlot {
        kdf: KDF_RECOVERY.to_string(),
        iterations: None,
        salt_b64: URL_SAFE_NO_PAD.encode(salt),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
        wrapped_dek_b64: URL_SAFE_NO_PAD.encode(&wrapped),
    })
}

fn encrypt_payload(
    user_id: &str,
    vault_version: u64,
    dek: &[u8; DEK_LEN],
    nonce: &[u8; NONCE_LEN],
    payload: &VaultPayload,
) -> Result<(String, String), String> {
    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|_| "Failed to serialize vault payload".to_string())?,
    );
    let aad = payload_aad(user_id, vault_version);
    let ciphertext = aes_gcm_seal(dek, nonce, aad.as_bytes(), &plaintext)?;
    Ok((
        URL_SAFE_NO_PAD.encode(nonce),
        URL_SAFE_NO_PAD.encode(&ciphertext),
    ))
}

fn aes_gcm_seal(
    key: &[u8; DEK_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| "Failed to initialize AES-256-GCM key".to_string())?;
    let less_safe = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut in_out = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
    in_out.extend_from_slice(plaintext);
    less_safe
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut *in_out)
        .map_err(|_| "Vault encryption failed".to_string())?;
    Ok(std::mem::take(&mut *in_out))
}

fn aes_gcm_open(
    key: &[u8; DEK_LEN],
    nonce_bytes: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if ciphertext.len() < TAG_LEN {
        return Err("Ciphertext is truncated".to_string());
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| "Failed to initialize AES-256-GCM key".to_string())?;
    let less_safe = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut in_out = Zeroizing::new(ciphertext.to_vec());
    let plain_len = less_safe
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| "Vault decryption failed".to_string())?
        .len();
    in_out.truncate(plain_len);
    Ok(in_out)
}

fn bytes_to_dek(raw: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>, String> {
    let arr: [u8; DEK_LEN] = raw
        .try_into()
        .map_err(|_| "Invalid unwrapped vault key length".to_string())?;
    Ok(Zeroizing::new(arr))
}

fn random_array<const N: usize>(rng: &SystemRandom) -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    rng.fill(&mut buf)
        .map_err(|_| "Failed to generate random bytes".to_string())?;
    Ok(buf)
}

fn decode_b64(input: &str, err_msg: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|_| err_msg.to_string())
}

fn decode_fixed_b64<const N: usize>(input: &str, err_msg: &str) -> Result<[u8; N], String> {
    let bytes = decode_b64(input, err_msg)?;
    bytes.try_into().map_err(|_| err_msg.to_string())
}

fn encode_crockford_base32_padded(bytes: &[u8], target_len: usize) -> String {
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = String::with_capacity(target_len);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    while out.len() < target_len {
        out.push('0');
    }
    out
}

fn decode_crockford_base32_exact(input: &str) -> Result<Zeroizing<[u8; RECOVERY_RAW_LEN]>, String> {
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Zeroizing::new([0u8; RECOVERY_RAW_LEN]);
    let mut written = 0usize;

    for ch in input.bytes() {
        let val =
            crockford_value(ch).ok_or_else(|| "Invalid recovery key character".to_string())?;
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if written >= RECOVERY_RAW_LEN {
                return Err("Invalid recovery key length".to_string());
            }
            out[written] = ((buffer >> bits) & 0xFF) as u8;
            written += 1;
        }
    }

    if written != RECOVERY_RAW_LEN {
        return Err("Invalid recovery key length".to_string());
    }
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if (buffer & mask) != 0 {
            return Err("Invalid recovery key padding bits".to_string());
        }
    }

    Ok(out)
}

fn crockford_value(byte: u8) -> Option<u8> {
    CROCKFORD_ALPHABET
        .iter()
        .position(|&b| b == byte)
        .map(|i| i as u8)
}
