//! Background cron and timer scheduler for deployed flows.
//!
//! Periodically inspects deployed flow snapshots for `cron-trigger` and `timer`
//! nodes (15s tick cadence; assumes single-instance scheduler deployment with SQLite WAL)
//! and fires their downstream branches via `FlowEngine`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Datelike, FixedOffset, Timelike, Utc};
use serde_json::json;
use tracing::{debug, error, info, warn};
use uuid::Uuid;
use z8run_core::flow::Flow;
use z8run_core::message::FlowMessage;

use crate::routes::{canvas_to_flow, restrict_to_trigger};
use crate::state::AppState;

/// Spawns the background scheduler task.
pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        let mut fired_cron: HashMap<(Uuid, String, i64), ()> = HashMap::new();
        let mut last_timer: HashMap<(Uuid, String), Instant> = HashMap::new();

        loop {
            tick.tick().await;
            let now_utc = Utc::now();
            let offset = configured_offset();
            let now_local = now_utc.with_timezone(&offset);
            let epoch_minute = now_utc.timestamp().div_euclid(60);

            // Prune dedup entries older than 5 minutes.
            fired_cron.retain(|(_, _, m), _| *m >= epoch_minute - 5);

            let deployments = match state.storage.list_deployments().await {
                Ok(d) => d,
                Err(e) => {
                    warn!(error = %e, "Cron scheduler failed to list deployments");
                    continue;
                }
            };

            let mut active_timer_keys: HashSet<(Uuid, String)> = HashSet::new();

            for (flow_id, owner_id, snapshot) in deployments {
                let Some(canvas_nodes) = snapshot
                    .metadata
                    .positions
                    .get("canvas_nodes")
                    .and_then(|v| v.as_array())
                else {
                    continue;
                };

                for node in canvas_nodes {
                    let enabled = node["data"]["enabled"].as_bool().unwrap_or(true);
                    if !enabled {
                        continue;
                    }
                    let Some(node_id) = node["id"].as_str().filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    let node_type = node["data"]["type"]
                        .as_str()
                        .or_else(|| node["data"]["nodeType"].as_str())
                        .unwrap_or("");
                    let config = &node["data"]["config"];

                    match node_type {
                        "cron-trigger" => {
                            let expr = config["cron"].as_str().unwrap_or("").trim();
                            if expr.is_empty() {
                                continue;
                            }
                            let node_offset = config["timezone"]
                                .as_str()
                                .and_then(parse_timezone_offset)
                                .unwrap_or(offset);
                            let dt = now_utc.with_timezone(&node_offset);
                            let key = (flow_id, node_id.to_string(), epoch_minute);
                            if fired_cron.contains_key(&key) {
                                continue;
                            }
                            match cron_matches(expr, dt) {
                                Ok(true) => {
                                    fired_cron.insert(key, ());
                                    let payload = json!({
                                        "trigger": "cron",
                                        "cron": expr,
                                        "timestamp": now_local.to_rfc3339(),
                                        "payload": config["payload"].clone(),
                                    });
                                    fire_scheduled_node(
                                        &state,
                                        flow_id,
                                        owner_id,
                                        &snapshot,
                                        node_id,
                                        payload,
                                    )
                                    .await;
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    debug!(flow_id = %flow_id, node_id, expr, error = %e, "Invalid cron expression");
                                }
                            }
                        }
                        "timer" => {
                            let interval_ms = timer_interval_ms(config);
                            let tkey = (flow_id, node_id.to_string());
                            active_timer_keys.insert(tkey.clone());
                            let due = match last_timer.get(&tkey) {
                                None => true,
                                Some(prev) => prev.elapsed() >= Duration::from_millis(interval_ms),
                            };
                            if due {
                                last_timer.insert(tkey, Instant::now());
                                let payload = json!({
                                    "trigger": "timer",
                                    "interval_ms": interval_ms,
                                    "timestamp": now_local.to_rfc3339(),
                                });
                                fire_scheduled_node(
                                    &state,
                                    flow_id,
                                    owner_id,
                                    &snapshot,
                                    node_id,
                                    payload,
                                )
                                .await;
                            }
                        }
                        _ => {}
                    }
                }
            }

            last_timer.retain(|k, _| active_timer_keys.contains(k));
        }
    });
}

fn timer_interval_ms(config: &serde_json::Value) -> u64 {
    let raw = config
        .get("interval")
        .and_then(|v| v.as_u64())
        .unwrap_or(5000);
    let unit = config.get("unit").and_then(|v| v.as_str()).unwrap_or("ms");
    let ms = match unit {
        "m" => raw.saturating_mul(60_000),
        "s" => raw.saturating_mul(1_000),
        _ => raw,
    };
    ms.max(100)
}

async fn fire_scheduled_node(
    state: &Arc<AppState>,
    flow_id: Uuid,
    owner_id: Uuid,
    snapshot: &Flow,
    node_id: &str,
    payload: serde_json::Value,
) {
    let epoch_before = state.deployment_epoch(flow_id);
    let (mut exec_flow, id_map) =
        match canvas_to_flow(snapshot, owner_id, state.vault.as_ref()).await {
            Ok(res) => res,
            Err(e) => {
                error!(flow_id = %flow_id, error = %e.message, "Failed to compile scheduled flow");
                return;
            }
        };
    let Some(&trigger_id) = id_map.get(node_id) else {
        warn!(flow_id = %flow_id, node_id, "Scheduled trigger node not found in compiled flow");
        return;
    };
    restrict_to_trigger(&mut exec_flow, trigger_id);

    // Abort launch if the flow was stopped or undeployed while awaiting vault resolution.
    if state.deployment_epoch(flow_id) != epoch_before {
        debug!(flow_id = %flow_id, node_id, "Scheduled launch aborted because deployment epoch changed");
        return;
    }
    match state.storage.get_deployment(flow_id).await {
        Ok(Some(_)) => {}
        _ => {
            debug!(flow_id = %flow_id, node_id, "Scheduled launch aborted because flow is no longer deployed");
            return;
        }
    }

    let trace_id = Uuid::now_v7();
    let msg = FlowMessage::new(Uuid::nil(), "schedule", payload, trace_id);
    if let Err(e) = state.engine.execute_with_trigger(exec_flow, Some(msg)).await {
        error!(flow_id = %flow_id, node_id, error = %e, "Failed to start scheduled flow");
    } else {
        info!(flow_id = %flow_id, node_id, trace_id = %trace_id, "Scheduled flow triggered");
    }
}

/// Resolves timezone offset from `GENERIC_TIMEZONE` or `TZ` (defaults to UTC).
pub fn configured_offset() -> FixedOffset {
    std::env::var("GENERIC_TIMEZONE")
        .ok()
        .or_else(|| std::env::var("TZ").ok())
        .as_deref()
        .and_then(parse_timezone_offset)
        .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap())
}

/// Parses common IANA names or `+/-HH:MM` offsets into a `FixedOffset`.
pub fn parse_timezone_offset(tz: &str) -> Option<FixedOffset> {
    let t = tz.trim();
    match t {
        "" => None,
        "UTC" | "Etc/UTC" | "Z" => FixedOffset::east_opt(0),
        "Asia/Makassar" | "Asia/Singapore" | "Asia/Kuala_Lumpur" | "WITA" => {
            FixedOffset::east_opt(8 * 3600)
        }
        "Asia/Jakarta" | "Asia/Bangkok" | "WIB" => FixedOffset::east_opt(7 * 3600),
        "Asia/Jayapura" | "Asia/Tokyo" | "WIT" => FixedOffset::east_opt(9 * 3600),
        _ if t.is_ascii()
            && (t.starts_with('+') || t.starts_with('-'))
            && t.len() == 6
            && &t[3..4] == ":" =>
        {
            let sign = if t.starts_with('-') { -1 } else { 1 };
            let hrs: i32 = t[1..3].parse().ok()?;
            let mins: i32 = t[4..6].parse().ok()?;
            FixedOffset::east_opt(sign * (hrs * 3600 + mins * 60))
        }
        _ => None,
    }
}

/// Matches a 5-field (or 6-field `[year]`) cron expression against `dt`.
pub fn cron_matches(expr: &str, dt: chrono::DateTime<FixedOffset>) -> Result<bool, String> {
    let fields: Vec<&str> = expr.split_whitespace().collect();
    if fields.len() < 5 || fields.len() > 6 {
        return Err("Cron expression must have 5 or 6 fields".to_string());
    }

    let min_set = parse_cron_field(fields[0], 0, 59)?;
    let hour_set = parse_cron_field(fields[1], 0, 23)?;
    let dom_set = parse_cron_field(fields[2], 1, 31)?;
    let month_set = parse_cron_field(fields[3], 1, 12)?;
    let dow_set = parse_cron_field_dow(fields[4])?;

    let year_ok = if fields.len() == 6 {
        if fields[5] == "*" {
            true
        } else {
            let y: i32 = fields[5].parse().map_err(|_| "Invalid year field")?;
            dt.year() == y
        }
    } else {
        true
    };

    let m = dt.minute() as usize;
    let h = dt.hour() as usize;
    let d = dt.day() as usize;
    let mon = dt.month() as usize;
    let dow = dt.weekday().num_days_from_sunday() as usize;

    Ok(year_ok && min_set[m] && hour_set[h] && dom_set[d] && month_set[mon] && dow_set[dow])
}

fn parse_cron_field_dow(field: &str) -> Result<Vec<bool>, String> {
    let mut allowed = parse_cron_field(field, 0, 7)?;
    // Both 0 and 7 represent Sunday in standard 5-field cron.
    if allowed.get(7).copied().unwrap_or(false) {
        allowed[0] = true;
    }
    allowed.truncate(7);
    Ok(allowed)
}

fn parse_cron_field(field: &str, min: u32, max: u32) -> Result<Vec<bool>, String> {
    let mut allowed = vec![false; (max as usize) + 1];
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("Empty cron list item".to_string());
        }
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: u32 = s.parse().map_err(|_| format!("Invalid step '{s}'"))?;
                if step == 0 {
                    return Err("Cron step must be >= 1".to_string());
                }
                (r, step)
            }
            None => (part, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let start: u32 = a.parse().map_err(|_| format!("Invalid range start '{a}'"))?;
            let end: u32 = b.parse().map_err(|_| format!("Invalid range end '{b}'"))?;
            if start < min || end > max || start > end {
                return Err(format!("Range {start}-{end} out of bounds {min}..={max}"));
            }
            (start, end)
        } else {
            let val: u32 = range_part
                .parse()
                .map_err(|_| format!("Invalid cron value '{range_part}'"))?;
            if val < min || val > max {
                return Err(format!("Value {val} out of bounds {min}..={max}"));
            }
            if step == 1 {
                (val, val)
            } else {
                (val, max)
            }
        };

        let mut v = start;
        while v <= end {
            allowed[v as usize] = true;
            match v.checked_add(step) {
                Some(next) => v = next,
                None => break,
            }
        }
    }
    Ok(allowed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn cron_parser_handles_intervals_ranges_and_timezones() {
        let wita = parse_timezone_offset("Asia/Makassar").expect("Asia/Makassar offset");
        assert_eq!(wita.local_minus_utc(), 8 * 3600);

        // Monday 2026-12-07 08:30:00 +08:00
        let dt = wita.with_ymd_and_hms(2026, 12, 7, 8, 30, 0).unwrap();
        assert!(cron_matches("*/5 * * * *", dt).unwrap());
        assert!(cron_matches("30 8 * * 1-5", dt).unwrap());
        assert!(!cron_matches("0 * * * *", dt).unwrap());
        assert!(!cron_matches("30 8 * * 0,6", dt).unwrap());

        // Top of hour
        let top = wita.with_ymd_and_hms(2026, 12, 7, 9, 0, 0).unwrap();
        assert!(cron_matches("0 * * * *", top).unwrap());
        assert!(cron_matches("*/5 * * * *", top).unwrap());

        // Non-ASCII timezone input must fail cleanly without panicking
        assert!(parse_timezone_offset("+é2:00").is_none());
        // Step near u32::MAX must not panic on overflow
        let mset = parse_cron_field("1/4294967295", 0, 59).unwrap();
        assert!(mset[1]);
        assert!(!mset[2]);
        // Timer defaults align with TimerNode
        assert_eq!(timer_interval_ms(&serde_json::json!({})), 5000);
        assert_eq!(timer_interval_ms(&serde_json::json!({"interval": 10})), 100);
    }
}
