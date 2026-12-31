#![forbid(unsafe_code)]

//! Legacy gateway data importer and parity harness for `agent-gateway`.
//!
//! - [`import`] copies apps, pools, accounts and the usage and cost history of a legacy gateway
//!   into the `agent-gateway` database. A run is one transaction and a repeat changes nothing.
//! - [`parity`] checks that `agent-gateway` honours the contract the legacy gateway gives its clients.

pub mod catalog;
pub mod cli;
pub mod digest;
pub mod error;
pub mod import;
pub mod legacy;
pub mod mapping;
pub mod money;
pub mod parity;
pub mod pg;
pub mod registry;
pub mod report;
pub mod s3_import;
pub mod source;
pub mod target;
pub mod target_postgres;
pub mod text;
pub mod transcripts;
pub mod usage;

pub use error::MigrateError;
