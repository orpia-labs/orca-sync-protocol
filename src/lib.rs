pub mod dto;
pub mod settings;
pub mod vault;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_SETTINGS_BYTES: usize = 65_536;
pub const MAX_VAULT_ENVELOPE_BYTES: usize = 131_072;
pub const MAX_MEDIA_BYTES: usize = 5_242_880;
pub const MAX_MEDIA_DIMENSION: u32 = 8192;
pub const NORMALIZED_MAX_EDGE: u32 = 1920;
pub const PBKDF2_ITERATIONS: u32 = 600_000;
pub const MIN_PASSPHRASE_CHARS: usize = 12;

pub use settings::SETTINGS_ALLOWLIST;
