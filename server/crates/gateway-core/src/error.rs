use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GuardError {
    #[error("provider \"{provider}\" is retired and cannot be used: {message}")]
    RetiredProvider { provider: String, message: String },

    #[error("direct HTTP blocked for provider \"{provider}\": {message}")]
    OAuthOnDirectHttp { provider: String, message: String },

    #[error("OAuth SDK/CLI track blocked for provider \"{provider}\": {message}")]
    PaidApiKeyOnOAuthTrack { provider: String, message: String },
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file \"{path}\": {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse TOML config: {0}")]
    TomlParse(String),

    #[error("failed to parse JSON config: {0}")]
    JsonParse(String),

    #[error("invalid configuration value for \"{field}\": {message}")]
    InvalidValue { field: String, message: String },

    #[error("invalid upstream \"{upstream}\": {source}")]
    GuardViolation {
        upstream: String,
        #[source]
        source: GuardError,
    },
}
