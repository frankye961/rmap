//! Optional AI interpretation, public web research, and local advisory retrieval.

pub mod config;
mod errors;
mod probe_context;
pub mod probes;
mod providers;
pub mod retrieval;
pub mod service;
mod web;

mod constants;
mod prompt;
