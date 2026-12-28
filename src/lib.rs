//! Things Cloud MCP: a remote MCP server for Things 3 that talks to Things
//! Cloud. See AGENTS.md for the layout and the safety invariants.

pub mod account;
pub mod crypto;
pub mod diagnose;
pub mod http;
pub mod mcp;
pub mod oauth;
pub mod store;
pub mod things;
pub mod tools;
pub mod util;

#[cfg(test)]
mod golden;
