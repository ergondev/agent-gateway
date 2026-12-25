use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Prefix of the app-token scope that grants Class B access to one engine.
pub const CLASS_B_SCOPE_PREFIX: &str = "class-b-";

/// Official vendor engines whose OAuth logins the gateway may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Agy,
    Claude,
    Codex,
    Grok,
}

impl Engine {
    pub const ALL: [Self; 4] = [Self::Agy, Self::Claude, Self::Codex, Self::Grok];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Grok => "grok",
        }
    }

    /// Scope an app token must list before it can lease or run this engine.
    pub fn scope(self) -> String {
        format!("{CLASS_B_SCOPE_PREFIX}{}", self.as_str())
    }
}

impl fmt::Display for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The path or row named an engine that has no Class B support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unknown Class B engine")]
pub struct UnknownEngine;

impl FromStr for Engine {
    type Err = UnknownEngine;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|engine| engine.as_str() == raw)
            .ok_or(UnknownEngine)
    }
}
