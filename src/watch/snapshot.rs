//! Fast point-in-time snapshot for the monitor loop. Reuses the inventory
//! checks that detect *state* (users, accounts, ports, services, persistence,
//! schedule, config, settings, apps) but skips the slow package-integrity scan and the `system` facts
//! (uptime changes every tick and would be pure noise).
//!
//! Caller: `watch::mod` diffs successive snapshots to find NEW findings.

use crate::checks::{self, Ctx};
use crate::model::Finding;

/// Collect the delta-relevant findings once.
pub fn collect(ctx: &Ctx) -> Vec<Finding> {
    let mut f = Vec::new();
    checks::users::run(ctx, &mut f);
    checks::accounts::run(ctx, &mut f);
    checks::ports::run(ctx, &mut f);
    checks::services::run(ctx, &mut f);
    checks::persistence::run(ctx, &mut f);
    checks::schedule::run(ctx, &mut f);
    checks::config::run(ctx, &mut f);
    checks::settings::run(ctx, &mut f);
    checks::apps::run(ctx, &mut f);
    f
}
