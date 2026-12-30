//! Check registry. Each submodule contributes findings to the report.
//!
//! Caller: `main.rs::run()` calls `run_all()`.

use crate::model::Finding;
use crate::osdetect::Family;

pub mod accounts;
pub mod apps;
pub mod config;
pub mod creds;
pub mod integrity;
pub mod persistence;
pub mod ports;
pub mod schedule;
pub mod services;
pub mod settings;
pub mod system;
pub mod users;

/// Context passed to every check.
pub struct Ctx {
    pub family: Family,
    pub is_root: bool,
    /// Wall-clock budget for the (slow) package-integrity scan.
    pub integrity_timeout: std::time::Duration,
}

/// Run every check module and collect all findings.
pub fn run_all(ctx: &Ctx) -> Vec<Finding> {
    let mut f = Vec::new();
    system::run(ctx, &mut f);
    users::run(ctx, &mut f);
    accounts::run(ctx, &mut f);
    ports::run(ctx, &mut f);
    services::run(ctx, &mut f);
    persistence::run(ctx, &mut f);
    schedule::run(ctx, &mut f);
    integrity::run(ctx, &mut f);
    config::run(ctx, &mut f);
    settings::run(ctx, &mut f);
    creds::run(ctx, &mut f);
    apps::run(ctx, &mut f);
    f
}
