//! Artex Universal: a domain-agnostic AI harness.
//!
//! The crate is organized around five boundaries:
//!
//! - [`model`] and [`provider`]: provider-neutral conversation state and the
//!   streaming clients that produce it.
//! - [`domain`]: purpose profiles that make the harness universal; a domain is
//!   a charter plus a capability posture, not a fork of the agent loop.
//! - [`tools`], [`policy`], [`store`]: typed tool execution, the single
//!   authorization point, and durable receipts, evidence and audit state.
//! - [`agent`]: the loop that ties completions, tools, compaction and budgets
//!   together.
//! - [`server`] and [`cli`]: the two front ends, both driving the same harness.

pub mod agent;
pub mod audit;
pub mod cli;
pub mod config;
pub mod domain;
pub mod error;
pub mod mcp;
pub mod mcp_server;
pub mod model;
pub mod notify;
pub mod otlp;
pub mod policy;
pub mod provider;
pub mod redact;
pub mod report;
pub mod secret;
pub mod server;
pub mod skills;
pub mod store;
pub mod telemetry;
pub mod tools;
pub mod ui;

pub use error::{HarnessError, Result};

/// Crate version, surfaced by the CLI and the API.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
