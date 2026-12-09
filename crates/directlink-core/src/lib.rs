//! Shared DirectLink configuration, EasyTier control and supervision.
#![forbid(unsafe_code)]
pub mod config;
pub mod daemon;
pub mod desktop_session;
pub mod devices;
pub mod diagnostics;
mod discovery;
pub use discovery::{AuthMetadata, Authorization};
pub mod easytier_cli;
pub mod forwarder;
mod maintenance;
pub mod secret;
pub mod sidecar;
