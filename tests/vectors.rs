use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use orca_sync_protocol::dto::{
    AiMessageDto, AiThreadDto, AppendAiMessageRequest, BootstrapResponse, ChangesResponse,
    ChartSnapshotMeta, ChatAttachmentDto, CommitMediaResponse, DeleteAiMessageResponse,
    HealthResponse, MediaMetadataResponse, MediaStatus, MediaVisibility, PresignUploadRequest,
    PresignUploadResponse, PutVaultRequest, PutVaultResponse, SyncChangeItem, SyncEntityType,
    SyncOp, SyncWsEvent, UpsertAiThreadRequest, UpsertSettingRequest, UpsertSettingResponse,
    VaultEntry, VaultEnvelope, VaultPayload, VaultStatusResponse,
};
use orca_sync_protocol::settings::{
    is_allowlisted_setting_key, sanitize_ai_config_for_sync, validate_setting_payload,
};
use orca_sync_protocol::vault::{
    create_vault_envelope, decrypt_payload_with_dek, merge_vault_payloads, rewrap_passphrase_slot,
    seal_payload_with_dek, seal_with_fixed_params, unlock_with_passphrase,
    unlock_with_recovery_key, DeterministicVaultParams, RecoveryKey,
};
use orca_sync_protocol::{
    MAX_MEDIA_BYTES, MAX_MEDIA_DIMENSION, MAX_SETTINGS_BYTES, MAX_VAULT_ENVELOPE_BYTES,
    MIN_PASSPHRASE_CHARS, NORMALIZED_MAX_EDGE, PBKDF2_ITERATIONS, PROTOCOL_VERSION,
    SETTINGS_ALLOWLIST,
};
use serde_json::json;
use std::collections::BTreeMap;

fn sample_payload() -> VaultPayload {
    VaultPayload {
        schema_version: 1,
        active_entry_id: Some("entry_01".to_string()),
        active_entry_updated_at_ms: 1_798_086_000_000,
        entries: vec![VaultEntry {
            id: "entry_01".to_string(),
            label: "OpenAI Primary".to_string(),
            base_url: "https://api.openai.com/v1".to_string(),
            api_key: "sk-test-super-secret-value-1234".to_string(),
            model: "gpt-4.1".to_string(),
            protocol: "chat".to_string(),
            updated_at_ms: 1_798_086_000_000,
        }],
    }
}

#[test]
fn test_protocol_constants_and_dto_wire_shapes() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(MAX_SETTINGS_BYTES, 65_536);
    assert_eq!(MAX_VAULT_ENVELOPE_BYTES, 131_072);
    assert_eq!(MAX_MEDIA_BYTES, 5_242_880);
    assert_eq!(MAX_MEDIA_DIMENSION, 8192);
    assert_eq!(NORMALIZED_MAX_EDGE, 1920);
    assert_eq!(PBKDF2_ITERATIONS, 600_000);
    assert_eq!(MIN_PASSPHRASE_CHARS, 12);
    assert_eq!(
        SETTINGS_ALLOWLIST,
        [
            "orca_ai_agent_config_v1",
            "orca_watchlist_groups_v1",
            "orca_theme",
            "orca_pitch_black",
            "orca_news_locale_v1",
            "orca_audio_config_v1",
            "orca_discord_rpc_v1",
        ]
    );

    let ws_event = SyncWsEvent::SyncChanged {
        seq: 42,
        entity_type: SyncEntityType::AiMessage,
        entity_id: "01944c50-0000-7000-8000-000000000001".to_string(),
        origin_device_id: "device-a-uuid".to_string(),
        created_at_ms: 1_798_086_005_000,
    };
    let ws_json = serde_json::to_value(&ws_event).expect("serialize ws event");
    assert_eq!(
        ws_json,
        json!({
            "type": "sync_changed",
            "seq": 42,
            "entityType": "ai_message",
            "entityId": "01944c50-0000-7000-8000-000000000001",
            "originDeviceId": "device-a-uuid",
            "createdAtMs": 1_798_086_005_000i64
        })
    );
    let roundtrip_ws: SyncWsEvent = serde_json::from_value(ws_json).expect("deserialize ws event");
    assert_eq!(roundtrip_ws, ws_event);

    assert_eq!(
        serde_json::to_value(MediaVisibility::Private).unwrap(),
        json!("private")
    );
    assert_eq!(
        serde_json::to_value(MediaVisibility::Community).unwrap(),
        json!("community")
    );
    assert_eq!(
        serde_json::to_value(MediaStatus::Pending).unwrap(),
        json!("pending")
    );
    assert_eq!(
        serde_json::to_value(MediaStatus::Ready).unwrap(),
        json!("ready")
    );
    assert_eq!(
        serde_json::to_value(SyncOp::Upsert).unwrap(),
        json!("upsert")
    );
    assert_eq!(
        serde_json::to_value(SyncOp::Delete).unwrap(),
        json!("delete")
    );

    let entry = &sample_payload().entries[0];
    let dbg = format!("{entry:?}");
    assert!(
        !dbg.contains(&entry.api_key),
        "VaultEntry Debug must redact api_key"
    );

    // Ensure all DTO structs compile and serialize cleanly with camelCase keys.
    let meta = ChartSnapshotMeta {
        symbol: Some("BTCUSDT_PERP".to_string()),
        timeframe: Some("1h".to_string()),
        chart_type: Some("candlestick".to_string()),
        indicators: vec!["EMA20".to_string()],
        captured_at_ms: 1_798_086_000_000,
    };
    let att = ChatAttachmentDto {
        media_id: "media-1".to_string(),
        mime_type: "image/webp".to_string(),
        width: Some(1920),
        height: Some(1080),
        size_bytes: 12_345,
        file_name: Some("snap.webp".to_string()),
        chart_meta: Some(meta.clone()),
    };
    let thread = AiThreadDto {
        id: "t-1".to_string(),
        title: "BTC breakout".to_string(),
        symbol_hint: Some("BTCUSDT_PERP".to_string()),
        timeframe_hint: Some("1h".to_string()),
        archived_at_ms: None,
        deleted_at_ms: None,
        created_at_ms: 1,
        updated_at_ms: 2,
        server_seq: 3,
    };
    let msg = AiMessageDto {
        id: "m-1".to_string(),
        thread_id: "t-1".to_string(),
        role: "user".to_string(),
        content: "Look at this".to_string(),
        thought: None,
        calls: Vec::new(),
        attachments: vec![att.clone()],
        deleted_at_ms: None,
        created_at_ms: 4,
        server_seq: 5,
    };
    let _ = serde_json::to_string(&UpsertAiThreadRequest {
        id: "t-1".to_string(),
        title: "BTC".to_string(),
        symbol_hint: None,
        timeframe_hint: None,
        archived_at_ms: None,
        deleted_at_ms: None,
        created_at_ms: 1,
        updated_at_ms: 2,
        origin_device_id: "dev-1".to_string(),
    })
    .unwrap();
    let _ = serde_json::to_string(&AppendAiMessageRequest {
        id: "m-1".to_string(),
        thread_id: "t-1".to_string(),
        role: "user".to_string(),
        content: "Hi".to_string(),
        thought: None,
        calls: Vec::new(),
        attachments: vec![att],
        created_at_ms: 4,
        origin_device_id: "dev-1".to_string(),
    })
    .unwrap();
    let _ = serde_json::to_string(&DeleteAiMessageResponse {
        id: "m-1".to_string(),
        deleted_at_ms: 9,
        server_seq: 10,
    })
    .unwrap();
    let _ = serde_json::to_string(&PresignUploadRequest {
        media_id: "media-1".to_string(),
        mime_type: "image/webp".to_string(),
        size_bytes: 100,
        sha256: "00".repeat(32),
        width: Some(100),
        height: Some(100),
        visibility: MediaVisibility::Private,
        chart_meta: Some(meta.clone()),
    })
    .unwrap();
    let _ = serde_json::to_string(&PresignUploadResponse {
        media_id: "media-1".to_string(),
        upload_url: "http://127.0.0.1/upload".to_string(),
        upload_method: "PUT".to_string(),
        upload_headers: BTreeMap::new(),
        expires_at_ms: 99,
    })
    .unwrap();
    let _ = serde_json::to_string(&CommitMediaResponse {
        media_id: "media-1".to_string(),
        status: MediaStatus::Ready,
        mime_type: "image/webp".to_string(),
        size_bytes: 100,
        width: 100,
        height: 100,
        sha256: "00".repeat(32),
        server_seq: 11,
    })
    .unwrap();
    let _ = serde_json::to_string(&MediaMetadataResponse {
        media_id: "media-1".to_string(),
        mime_type: "image/webp".to_string(),
        size_bytes: 100,
        width: Some(100),
        height: Some(100),
        sha256: "00".repeat(32),
        chart_meta: Some(meta),
        download_url: "http://127.0.0.1/dl".to_string(),
        expires_at_ms: 99,
    })
    .unwrap();
    let _ = serde_json::to_string(&ChangesResponse {
        latest_seq: 5,
        has_more: false,
        changes: vec![SyncChangeItem {
            seq: 5,
            entity_type: SyncEntityType::AiMessage,
            entity_id: "m-1".to_string(),
            op: SyncOp::Upsert,
            origin_device_id: "dev-1".to_string(),
            created_at_ms: 4,
            data: Some(json!({"ok": true})),
        }],
    })
    .unwrap();
    let _ = serde_json::to_string(&BootstrapResponse {
        user_id: "u-1".to_string(),
        latest_seq: 5,
        vault: None,
        settings: vec![UpsertSettingResponse {
            applied: true,
            key: "orca_theme".to_string(),
            value_json: "\"dark\"".to_string(),
            updated_at_ms: 1,
            version: 1,
            server_seq: 1,
        }],
        ai_threads: vec![thread],
        ai_messages: vec![msg],
    })
    .unwrap();
    let _ = serde_json::to_string(&UpsertSettingRequest {
        value_json: "\"dark\"".to_string(),
        updated_at_ms: 1,
        origin_device_id: "dev-1".to_string(),
    })
    .unwrap();
    let _ = serde_json::to_string(&HealthResponse {
        status: "ok".to_string(),
        store: "sqlite".to_string(),
        media: "local".to_string(),
        broker: "memory".to_string(),
        protocol_version: PROTOCOL_VERSION,
    })
    .unwrap();
    let _ = serde_json::to_string(&VaultStatusResponse {
        exists: false,
        vault: None,
    })
    .unwrap();
}

#[test]
fn test_vault_roundtrip_and_recovery_key() {
    let user_id = "user-uuid-roundtrip-01";
    let passphrase = "correct horse battery staple";
    let payload = sample_payload();

    let (env, dek, recovery_key) =
        create_vault_envelope(user_id, passphrase, &payload, 1_798_086_000_000)
            .expect("create vault");
    assert_eq!(env.envelope_version, 1);
    assert_eq!(env.vault_version, 1);
    assert_eq!(env.cipher, "aes-256-gcm");
    assert_eq!(env.passphrase_slot.kdf, "pbkdf2-hmac-sha256");
    assert_eq!(env.passphrase_slot.iterations, Some(PBKDF2_ITERATIONS));
    assert_eq!(env.recovery_slot.kdf, "hkdf-sha256");
    assert_eq!(env.recovery_slot.iterations, None);

    // Wire JSON matches Spec §6.2 (iterations omitted from recoverySlot).
    let env_json = serde_json::to_value(&env).expect("serialize envelope");
    assert!(env_json["recoverySlot"].get("iterations").is_none());
    assert_eq!(env_json["passphraseSlot"]["iterations"], json!(600_000));
    let env_rt: VaultEnvelope =
        serde_json::from_value(env_json).expect("deserialize envelope roundtrip");
    assert_eq!(env_rt, env);

    // Unlock with passphrase.
    let (dek_from_pass, payload_from_pass) =
        unlock_with_passphrase(user_id, &env, passphrase).expect("unlock passphrase");
    assert_eq!(*dek_from_pass, *dek);
    assert_eq!(payload_from_pass, payload);

    // Recovery key format and flexible parsing (lowercase/whitespace/no prefix).
    let formatted = recovery_key.format();
    assert!(formatted.starts_with("ORCA-"));
    let parts: Vec<&str> = formatted.split('-').collect();
    assert_eq!(parts.len(), 7);
    assert!(parts[1..].iter().all(|p| p.len() == 5));
    assert!(
        !format!("{recovery_key:?}").contains(&formatted[5..10]),
        "RecoveryKey Debug must redact secret"
    );

    let parsed_exact = RecoveryKey::parse(&formatted).expect("parse exact");
    assert_eq!(parsed_exact.as_bytes(), recovery_key.as_bytes());
    let parsed_lower_ws = RecoveryKey::parse(&format!(
        "  {}  ",
        formatted.to_lowercase().replace('-', " ")
    ))
    .expect("parse lowercase whitespace");
    assert_eq!(parsed_lower_ws.as_bytes(), recovery_key.as_bytes());
    let body_only = formatted.strip_prefix("ORCA-").unwrap().replace('-', "");
    let parsed_body = RecoveryKey::parse(&body_only).expect("parse body only");
    assert_eq!(parsed_body.as_bytes(), recovery_key.as_bytes());

    let (dek_from_rec, payload_from_rec) =
        unlock_with_recovery_key(user_id, &env, &parsed_lower_ws).expect("unlock recovery");
    assert_eq!(*dek_from_rec, *dek);
    assert_eq!(payload_from_rec, payload);

    // Seal updated payload with existing DEK.
    let mut updated = payload.clone();
    updated.entries[0].label = "OpenAI Updated".to_string();
    updated.entries[0].updated_at_ms = 1_798_086_010_000;
    let env2 = seal_payload_with_dek(user_id, 2, &dek, &env, &updated, 1_798_086_010_000)
        .expect("seal v2");
    assert_eq!(env2.vault_version, 2);
    assert_ne!(env2.payload_nonce_b64, env.payload_nonce_b64);
    assert_eq!(
        decrypt_payload_with_dek(user_id, &dek, &env2).expect("decrypt v2"),
        updated
    );

    // PutVaultRequest/Response serialization check.
    let req = PutVaultRequest {
        expected_version: 1,
        envelope: env2.clone(),
        origin_device_id: "device-a".to_string(),
    };
    let resp = PutVaultResponse {
        vault_version: 2,
        server_seq: 12,
        envelope: env2.clone(),
    };
    let _ = serde_json::to_string(&req).unwrap();
    let _ = serde_json::to_string(&resp).unwrap();

    // Rewrap passphrase WITHOUT rotating recovery key.
    let new_pass_1 = "new passphrase number one!";
    let (env3, rotated_none) =
        rewrap_passphrase_slot(user_id, &dek, &env2, new_pass_1, false, 1_798_086_020_000)
            .expect("rewrap keep recovery");
    assert!(rotated_none.is_none());
    assert_eq!(env3.vault_version, 3);
    assert!(unlock_with_passphrase(user_id, &env3, passphrase).is_err());
    let (dek3, payload3) =
        unlock_with_passphrase(user_id, &env3, new_pass_1).expect("unlock new pass 1");
    assert_eq!(*dek3, *dek);
    assert_eq!(payload3, updated);
    let (dek3_rec, payload3_rec) =
        unlock_with_recovery_key(user_id, &env3, &recovery_key).expect("old recovery still works");
    assert_eq!(*dek3_rec, *dek);
    assert_eq!(payload3_rec, updated);

    // Rewrap passphrase WITH rotating recovery key.
    let new_pass_2 = "another fresh passphrase two!";
    let (env4, rotated_some) =
        rewrap_passphrase_slot(user_id, &dek, &env3, new_pass_2, true, 1_798_086_030_000)
            .expect("rewrap rotate recovery");
    let new_recovery = rotated_some.expect("must issue new recovery key");
    assert_eq!(env4.vault_version, 4);
    assert!(unlock_with_passphrase(user_id, &env4, new_pass_1).is_err());
    assert!(unlock_with_recovery_key(user_id, &env4, &recovery_key).is_err());
    let (dek4, payload4) =
        unlock_with_passphrase(user_id, &env4, new_pass_2).expect("unlock new pass 2");
    assert_eq!(*dek4, *dek);
    assert_eq!(payload4, updated);
    let (dek4_rec, payload4_rec) =
        unlock_with_recovery_key(user_id, &env4, &new_recovery).expect("new recovery works");
    assert_eq!(*dek4_rec, *dek);
    assert_eq!(payload4_rec, updated);
}

#[test]
fn test_vault_rejects_wrong_passphrase_tampered_aad_and_bad_checksum() {
    let user_id = "user-uuid-negative-01";
    let passphrase = "secret phrase with spaces";
    let payload = sample_payload();
    let (env, dek, recovery_key) =
        create_vault_envelope(user_id, passphrase, &payload, 1_798_086_000_000)
            .expect("create vault");

    // Wrong passphrase must fail without echoing passphrase.
    let wrong_pass = "wrong passphrase attempt 123";
    let err = unlock_with_passphrase(user_id, &env, wrong_pass).unwrap_err();
    assert!(!err.contains(wrong_pass));
    assert!(!err.contains(passphrase));

    // Whitespace-only (12 spaces) and 11-char passphrases rejected without echoing.
    let spaces = "            ";
    let err_ws = create_vault_envelope(user_id, spaces, &payload, 1).unwrap_err();
    assert!(!err_ws.contains(spaces));
    let short = "elevenchars";
    assert_eq!(short.chars().count(), 11);
    let err_short = create_vault_envelope(user_id, short, &payload, 1).unwrap_err();
    assert!(!err_short.contains(short));
    let err_unlock_short = unlock_with_passphrase(user_id, &env, short).unwrap_err();
    assert!(!err_unlock_short.contains(short));

    // Leading/trailing whitespace is preserved (not trimmed) during derivation.
    let padded_pass = "  padded pass!  ";
    assert!(padded_pass.chars().count() >= MIN_PASSPHRASE_CHARS);
    let (padded_env, _, _) =
        create_vault_envelope(user_id, padded_pass, &payload, 1).expect("padded pass allowed");
    assert!(unlock_with_passphrase(user_id, &padded_env, padded_pass.trim()).is_err());
    assert!(unlock_with_passphrase(user_id, &padded_env, padded_pass).is_ok());

    // Flipped ciphertext byte.
    let mut ct = URL_SAFE_NO_PAD
        .decode(&env.payload_ciphertext_b64)
        .expect("decode ct");
    ct[0] ^= 0x01;
    let mut tampered = env.clone();
    tampered.payload_ciphertext_b64 = URL_SAFE_NO_PAD.encode(&ct);
    assert!(unlock_with_passphrase(user_id, &tampered, passphrase).is_err());
    assert!(decrypt_payload_with_dek(user_id, &dek, &tampered).is_err());

    // Mismatched user_id AAD.
    assert!(unlock_with_passphrase("user-uuid-other", &env, passphrase).is_err());
    assert!(unlock_with_recovery_key("user-uuid-other", &env, &recovery_key).is_err());
    assert!(decrypt_payload_with_dek("user-uuid-other", &dek, &env).is_err());

    // Mismatched vault_version AAD.
    let mut wrong_ver = env.clone();
    wrong_ver.vault_version = 99;
    assert!(decrypt_payload_with_dek(user_id, &dek, &wrong_ver).is_err());
    assert!(unlock_with_passphrase(user_id, &wrong_ver, passphrase).is_err());

    // Single-char typo in recovery key must fail without echoing input.
    let formatted = recovery_key.format();
    let mut chars: Vec<char> = formatted.chars().collect();
    // Flip a character inside the first payload group (index 5).
    chars[5] = if chars[5] == '0' { '1' } else { '0' };
    let typo: String = chars.into_iter().collect();
    let err_typo = RecoveryKey::parse(&typo).unwrap_err();
    assert!(!err_typo.contains(&typo));

    // Reject ambiguous Crockford chars (I, L, O, U) and nonzero trailing padding bits.
    let mut bad_alpha: Vec<char> = formatted.chars().collect();
    bad_alpha[5] = 'O';
    assert!(RecoveryKey::parse(&bad_alpha.into_iter().collect::<String>()).is_err());
    let mut bad_pad: Vec<char> = formatted.chars().collect();
    // Last char of 30-char encoding carries only zero padding bits.
    *bad_pad.last_mut().unwrap() = '1';
    assert!(RecoveryKey::parse(&bad_pad.into_iter().collect::<String>()).is_err());
}

#[test]
fn test_vault_deterministic_cross_platform_vector() {
    // Fixed JSON vector fixture shared with Phase 2 React Native WebCrypto tests.
    // All inputs are non-secret synthetic test values.
    let vector: serde_json::Value = json!({
        "userId": "user-vector-0001",
        "vaultVersion": 7,
        "passphrase": "orca-vector-passphrase",
        "iterations": 600000,
        "recoverySecretHex": "00112233445566778899aabbccddeeff",
        "expectedRecoveryKey": "ORCA-008J4-CT4AN-K7F24-SNAXW-SQFEZ-YMFM0",
        "dekHex": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        "payloadNonceHex": "a1a2a3a4a5a6a7a8a9aaabac",
        "passphraseSaltHex": "101112131415161718191a1b1c1d1e1f",
        "passphraseNonceHex": "b1b2b3b4b5b6b7b8b9babbbc",
        "recoverySaltHex": "202122232425262728292a2b2c2d2e2f",
        "recoveryNonceHex": "c1c2c3c4c5c6c7c8c9cacbcc",
        "updatedAtMs": 1798086000000i64,
        "payload": {
            "schemaVersion": 1,
            "activeEntryId": "entry_vec",
            "activeEntryUpdatedAtMs": 1798086000000i64,
            "entries": [
                {
                    "id": "entry_vec",
                    "label": "Vector Provider",
                    "baseUrl": "https://api.openai.com/v1",
                    "apiKey": "sk-vector-not-real",
                    "model": "gpt-4.1",
                    "protocol": "chat",
                    "updatedAtMs": 1798086000000i64
                }
            ]
        },
        "expected": {
            "payloadCiphertextB64": "iQ9kiGHUMCAY04eWRbYhMgPtLSZ3ULF4UgVvYhwogozmBLLzgSgRRD7zdhYQeyX7KSg8NCe0KFuSFf2Oi3N__zmeuLJa68QmGnFpdjU5eEQCTkCHHnfNei1jVUV2OZl2rYrMGZ82HRkeP6-v-wJnHfHSN7hOic64gYVbW1pdjFi77XxH8FQU0MQyzHr0X_cXbGeOu-ReUujc8MHiTDFuEcM28UVy-evRbArqyU-P3R3VbeYbISQ6zXoWnfFufhLDdNXcYejeraPNP3gK-JS5mudTxl-zI-Ws91Oxh9xrAR1Ky9DwqHcBzX7MSfvPyFiZ_bHQ7ieqJMQJfbXuIz0Q9sSy7Ilxl5Uvb_wRC7YHsDxB5uJvFSLrsNW9LXqdIDANsPVK",
            "passphraseWrappedDekB64": "Dcruc33JQJIzvbpnsKBjNbd21NMMjIe0RLPiS86oa6FYeCPvrltXq6PE9CNLxF8H",
            "recoveryWrappedDekB64": "5viiFl-55NBKAx2PcoKbWL7io5j3Uz4nune1NSlFDp1dxtovStjLKxuf3yHh5LUi"
        }
    });

    let recovery_secret: [u8; 16] = hex::decode(vector["recoverySecretHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let dek: [u8; 32] = hex::decode(vector["dekHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let payload_nonce: [u8; 12] = hex::decode(vector["payloadNonceHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let passphrase_salt: [u8; 16] = hex::decode(vector["passphraseSaltHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let passphrase_nonce: [u8; 12] = hex::decode(vector["passphraseNonceHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let recovery_salt: [u8; 16] = hex::decode(vector["recoverySaltHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let recovery_nonce: [u8; 12] = hex::decode(vector["recoveryNonceHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    let payload: VaultPayload = serde_json::from_value(vector["payload"].clone()).unwrap();
    let params = DeterministicVaultParams {
        user_id: vector["userId"].as_str().unwrap(),
        vault_version: vector["vaultVersion"].as_u64().unwrap(),
        passphrase: vector["passphrase"].as_str().unwrap(),
        iterations: vector["iterations"].as_u64().unwrap() as u32,
        recovery_secret,
        dek,
        payload_nonce,
        passphrase_salt,
        passphrase_nonce,
        recovery_salt,
        recovery_nonce,
        now_ms: vector["updatedAtMs"].as_i64().unwrap(),
    };

    let env = seal_with_fixed_params(&params, &payload).expect("deterministic seal");

    let rec = RecoveryKey::from_bytes(recovery_secret);
    assert_eq!(
        rec.format(),
        vector["expectedRecoveryKey"].as_str().unwrap()
    );
    assert_eq!(
        RecoveryKey::parse(&rec.format()).unwrap().as_bytes(),
        &recovery_secret
    );

    assert_eq!(
        env.payload_ciphertext_b64,
        vector["expected"]["payloadCiphertextB64"].as_str().unwrap()
    );
    assert_eq!(
        env.passphrase_slot.wrapped_dek_b64,
        vector["expected"]["passphraseWrappedDekB64"]
            .as_str()
            .unwrap()
    );
    assert_eq!(
        env.recovery_slot.wrapped_dek_b64,
        vector["expected"]["recoveryWrappedDekB64"]
            .as_str()
            .unwrap()
    );

    let (unlocked_dek, unlocked_payload) =
        unlock_with_passphrase(params.user_id, &env, params.passphrase).unwrap();
    assert_eq!(*unlocked_dek, dek);
    assert_eq!(unlocked_payload, payload);

    let (rec_dek, rec_payload) = unlock_with_recovery_key(params.user_id, &env, &rec).unwrap();
    assert_eq!(*rec_dek, dek);
    assert_eq!(rec_payload, payload);
}

#[test]
fn test_vault_merge_preserves_active_entry_on_backup_edit() {
    let local = VaultPayload {
        schema_version: 1,
        active_entry_id: Some("entry_primary".to_string()),
        active_entry_updated_at_ms: 100,
        entries: vec![
            VaultEntry {
                id: "entry_primary".to_string(),
                label: "Primary".to_string(),
                base_url: "https://api.openai.com/v1".to_string(),
                api_key: "sk-primary".to_string(),
                model: "gpt-4.1".to_string(),
                protocol: "chat".to_string(),
                updated_at_ms: 100,
            },
            VaultEntry {
                id: "entry_backup".to_string(),
                label: "Backup Edited Locally".to_string(),
                base_url: "https://api.deepseek.com/v1".to_string(),
                api_key: "sk-backup-new".to_string(),
                model: "deepseek-chat".to_string(),
                protocol: "chat".to_string(),
                updated_at_ms: 200,
            },
        ],
    };
    let remote = VaultPayload {
        schema_version: 1,
        active_entry_id: Some("entry_other".to_string()),
        active_entry_updated_at_ms: 180,
        entries: vec![
            VaultEntry {
                id: "entry_backup".to_string(),
                label: "Backup Older Remote".to_string(),
                base_url: "https://api.deepseek.com/v1".to_string(),
                api_key: "sk-backup-old".to_string(),
                model: "deepseek-chat".to_string(),
                protocol: "chat".to_string(),
                updated_at_ms: 150,
            },
            VaultEntry {
                id: "entry_other".to_string(),
                label: "Other".to_string(),
                base_url: "https://openrouter.ai/api/v1".to_string(),
                api_key: "sk-other".to_string(),
                model: "openai/gpt-4.1".to_string(),
                protocol: "chat".to_string(),
                updated_at_ms: 180,
            },
        ],
    };

    let merged = merge_vault_payloads(&local, &remote);
    assert_eq!(merged.active_entry_id.as_deref(), Some("entry_other"));
    assert_eq!(merged.active_entry_updated_at_ms, 180);

    let backup = merged
        .entries
        .iter()
        .find(|e| e.id == "entry_backup")
        .expect("backup entry present");
    assert_eq!(backup.label, "Backup Edited Locally");
    assert_eq!(backup.api_key, "sk-backup-new");
    assert_eq!(backup.updated_at_ms, 200);
    assert!(merged.entries.iter().any(|e| e.id == "entry_primary"));
    assert!(merged.entries.iter().any(|e| e.id == "entry_other"));

    // Exact timestamp tie: remote wins both entry and active_entry_id.
    let mut tie_local = local.clone();
    tie_local.active_entry_updated_at_ms = 180;
    tie_local.entries[1].updated_at_ms = 150;
    let tie_merged = merge_vault_payloads(&tie_local, &remote);
    assert_eq!(tie_merged.active_entry_id.as_deref(), Some("entry_other"));
    let tie_backup = tie_merged
        .entries
        .iter()
        .find(|e| e.id == "entry_backup")
        .unwrap();
    assert_eq!(tie_backup.label, "Backup Older Remote");
}

#[test]
fn test_settings_guard_rejects_secrets_and_strips_insecure_http_origin() {
    for key in SETTINGS_ALLOWLIST {
        assert!(is_allowlisted_setting_key(key));
    }
    assert!(!is_allowlisted_setting_key("orca_chart_layouts_v1"));
    assert!(!is_allowlisted_setting_key("ai-provider"));

    // Valid allowlisted settings pass.
    assert!(validate_setting_payload("orca_theme", "\"dark\"").is_ok());
    assert!(validate_setting_payload("orca_pitch_black", "true").is_ok());
    assert!(validate_setting_payload(
        "orca_ai_agent_config_v1",
        r#"{"temperature":0.2,"customSystemPrompt":"Be concise."}"#
    )
    .is_ok());

    // Non-allowlisted key fails.
    assert!(validate_setting_payload("unknown_key", "{}").is_err());

    // Recursive forbidden secret keys fail.
    for payload in [
        r#"{"a":{"api_key":"x"}}"#,
        r#"{"access-token":"x"}"#,
        r#"{"Authorization":"x"}"#,
        r#"{"nested":[{"clientSecret":"x"}]}"#,
        r#"{"user_password":"x"}"#,
        r#"{"cloudCredential":"x"}"#,
        r#"{"rsa-private-key":"x"}"#,
    ] {
        assert!(
            validate_setting_payload("orca_watchlist_groups_v1", payload).is_err(),
            "expected rejection for {payload}"
        );
    }

    // Invalid JSON fails.
    assert!(validate_setting_payload("orca_theme", "not-json").is_err());

    // > 64 KiB fails.
    let huge = format!("\"{}\"", "a".repeat(MAX_SETTINGS_BYTES));
    assert!(huge.len() > MAX_SETTINGS_BYTES);
    assert!(validate_setting_payload("orca_theme", &huge).is_err());

    // orca_ai_agent_config_v1 rejects provider/security fields and arbitrary extra keys.
    for forbidden in [
        r#"{"baseUrl":"https://api.openai.com/v1"}"#,
        r#"{"model":"gpt-4.1"}"#,
        r#"{"protocol":"chat"}"#,
        r#"{"apiKey":"sk-123"}"#,
        r#"{"insecureHttpOrigin":"http://10.0.0.2:8080"}"#,
        r#"{"temperature":0.2,"endpoint":"https://evil.example"}"#,
        r#"{"customHeaders":{"x":"y"}}"#,
    ] {
        assert!(
            validate_setting_payload("orca_ai_agent_config_v1", forbidden).is_err(),
            "expected rejection for {forbidden}"
        );
    }

    // sanitize_ai_config_for_sync keeps ONLY temperature and customSystemPrompt.
    let raw = r#"{
        "baseUrl": "http://10.0.0.2:8080/v1",
        "model": "gpt-4.1",
        "protocol": "responses",
        "temperature": 0.35,
        "insecureHttpOrigin": "http://10.0.0.2:8080",
        "customSystemPrompt": "Focus on macro catalysts.",
        "apiKey": "sk-must-drop"
    }"#;
    let sanitized = sanitize_ai_config_for_sync(raw).expect("sanitize ai config");
    let parsed: serde_json::Value = serde_json::from_str(&sanitized).unwrap();
    let obj = parsed.as_object().unwrap();
    assert_eq!(obj.len(), 2);
    assert_eq!(obj.get("temperature"), Some(&json!(0.35)));
    assert_eq!(
        obj.get("customSystemPrompt"),
        Some(&json!("Focus on macro catalysts."))
    );
    assert!(validate_setting_payload("orca_ai_agent_config_v1", &sanitized).is_ok());
}
