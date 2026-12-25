use serde_json::{Map, Value};

use crate::MAX_SETTINGS_BYTES;

pub const SETTINGS_ALLOWLIST: [&str; 7] = [
    "orca_ai_agent_config_v1",
    "orca_watchlist_groups_v1",
    "orca_theme",
    "orca_pitch_black",
    "orca_news_locale_v1",
    "orca_audio_config_v1",
    "orca_discord_rpc_v1",
];

const AI_CONFIG_KEY: &str = "orca_ai_agent_config_v1";
const ALLOWED_AI_CONFIG_KEYS: [&str; 2] = ["temperature", "customSystemPrompt"];

const FORBIDDEN_SECRET_PATTERNS: [&str; 7] = [
    "apikey",
    "secret",
    "token",
    "password",
    "credential",
    "privatekey",
    "authorization",
];

const FORBIDDEN_AI_CONFIG_KEYS: [&str; 5] = [
    "baseurl",
    "model",
    "protocol",
    "apikey",
    "insecurehttporigin",
];

pub fn is_allowlisted_setting_key(key: &str) -> bool {
    SETTINGS_ALLOWLIST.contains(&key)
}

pub fn validate_setting_payload(key: &str, value_json: &str) -> Result<(), String> {
    if !is_allowlisted_setting_key(key) {
        return Err("Setting key is not allowlisted for sync".to_string());
    }
    if value_json.len() > MAX_SETTINGS_BYTES {
        return Err(format!(
            "Setting payload exceeds maximum size of {MAX_SETTINGS_BYTES} bytes"
        ));
    }
    let value: Value = serde_json::from_str(value_json)
        .map_err(|_| "Setting payload must be valid JSON".to_string())?;

    scan_forbidden_keys(&value, FORBIDDEN_SECRET_PATTERNS.as_slice(), "secret")?;

    if key == AI_CONFIG_KEY {
        let Some(obj) = value.as_object() else {
            return Err("orca_ai_agent_config_v1 payload must be a JSON object".to_string());
        };
        scan_forbidden_keys(&value, FORBIDDEN_AI_CONFIG_KEYS.as_slice(), "provider")?;
        if obj
            .keys()
            .any(|k| !ALLOWED_AI_CONFIG_KEYS.contains(&k.as_str()))
        {
            return Err("orca_ai_agent_config_v1 payload contains unsupported field".to_string());
        }
    }

    Ok(())
}

pub fn sanitize_ai_config_for_sync(raw_json: &str) -> Result<String, String> {
    let value: Value = serde_json::from_str(raw_json)
        .map_err(|_| "AI config payload must be valid JSON".to_string())?;
    let obj = value
        .as_object()
        .ok_or_else(|| "AI config payload must be a JSON object".to_string())?;

    let mut sanitized = Map::new();
    if let Some(temperature) = obj.get("temperature") {
        sanitized.insert("temperature".to_string(), temperature.clone());
    }
    if let Some(prompt) = obj.get("customSystemPrompt") {
        sanitized.insert("customSystemPrompt".to_string(), prompt.clone());
    }

    let out = serde_json::to_string(&Value::Object(sanitized))
        .map_err(|_| "Failed to serialize sanitized AI config".to_string())?;
    validate_setting_payload(AI_CONFIG_KEY, &out)?;
    Ok(out)
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn scan_forbidden_keys(value: &Value, patterns: &[&str], category: &str) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let normalized = normalize_key(k);
                if let Some(matched) = patterns.iter().find(|p| normalized.contains(**p)) {
                    return Err(format!(
                        "Setting payload contains forbidden {category} field matching '{matched}'"
                    ));
                }
                scan_forbidden_keys(v, patterns, category)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_forbidden_keys(item, patterns, category)?;
            }
        }
        _ => {}
    }
    Ok(())
}
