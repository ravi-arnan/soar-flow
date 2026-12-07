//! SOAR Fleet & Decision Registry Action node (`soar-fleet-action`).
//!
//! Integrates with `fleet-monitor` (`/webhook-log`, `/api/commands`) and
//! `alert-log` (`/decision/pending`, `/decision/resolve`, `/decision/escalate`),
//! enforcing system-file and protected-domain safety guards.

use reqwest::Method;
use serde_json::{json, Value};

use super::soar_common::{
    http_json, is_system_file_path, resolve_alert_log_url, resolve_fleet_url, resolve_trusted_token,
};
use crate::configure_fields;
use crate::engine::NodeExecutor;
use crate::error::Z8Result;
use crate::message::FlowMessage;
use crate::node_factory;
use crate::utils::node_helpers::require_one_of;

const PROTECTED_DOMAINS: &[&str] = &[
    "localhost",
    "localdomain",
    "local",
    "internal",
    "lan",
    "wazuh.com",
    "tailscale.com",
    "cloudflare.com",
    "github.com",
    "googleapis.com",
    "google.com",
    "virustotal.com",
    "abuse.ch",
    "telegram.org",
    "ubuntu.com",
    "debian.org",
    "nixos.org",
    "microsoft.com",
    "windowsupdate.com",
    "apple.com",
];

pub struct SoarFleetNode {
    name: String,
    operation: String,
    fleet_url: String,
    alert_log_url: String,
    dry_run: bool,
}

pub fn extract_valid_domain(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("target domain kosong");
    }
    let host = if let Ok(parsed) = url::Url::parse(s) {
        parsed.host_str().unwrap_or("").to_string()
    } else {
        s.split("://")
            .nth(1)
            .unwrap_or(s)
            .split(['/', '?', '#', ':'])
            .next()
            .unwrap_or("")
            .to_string()
    };
    let domain = host.to_ascii_lowercase().trim().trim_end_matches('.').to_string();
    if domain.is_empty()
        || domain.parse::<std::net::IpAddr>().is_ok()
        || domain.contains(':')
    {
        return Err("target bukan domain valid");
    }
    if PROTECTED_DOMAINS
        .iter()
        .any(|p| domain == *p || domain.ends_with(&format!(".{p}")))
    {
        return Err("domain termasuk daftar protected");
    }
    Ok(domain)
}

fn first_non_blank(payload: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = payload.get(*k).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

pub fn build_webhook_log_payload(payload: &Value) -> Value {
    let ts = first_non_blank(payload, &["ts", "timestamp"]);
    let ts = if ts.is_empty() {
        chrono::Utc::now().to_rfc3339()
    } else {
        ts
    };
    let agent = first_non_blank(payload, &["agent", "agent_name"]);
    let agent = if agent.is_empty() { "-".to_string() } else { agent };
    let agent_id = first_non_blank(payload, &["agent_id", "agentId"]);
    let agent_id = if agent_id.is_empty() { "-".to_string() } else { agent_id };
    let url = first_non_blank(payload, &["url"]);
    let path = first_non_blank(payload, &["path", "filepath", "filePath", "url"]);
    let path = if path.is_empty() { "-".to_string() } else { path };
    let hash = first_non_blank(payload, &["hash"]);
    let severity = first_non_blank(payload, &["severity"]);
    let severity = if severity.is_empty() { "INFO".to_string() } else { severity };
    let verdict = first_non_blank(payload, &["verdict", "decision", "policy_tier"]);
    let rule_id = first_non_blank(payload, &["rule_id"]);
    let rule_desc = first_non_blank(payload, &["rule_desc", "rule_description"]);
    let ai = first_non_blank(payload, &["ai", "ai_response"]);

    let explicit_status = first_non_blank(payload, &["status"]);
    let q_res = payload.pointer("/fleet_quarantine/result").and_then(|v| v.as_str());
    let s_res = payload.pointer("/fleet_sinkhole/result").and_then(|v| v.as_str());
    let status = if !explicit_status.is_empty() {
        explicit_status
    } else if q_res == Some("queued") {
        "quarantined".to_string()
    } else if q_res == Some("skipped-system-file") {
        "notify-hold".to_string()
    } else if s_res == Some("queued") {
        "sinkholed".to_string()
    } else if q_res == Some("failed") || s_res == Some("failed") {
        "ar-failed".to_string()
    } else if payload.get("needs_decision").and_then(|v| v.as_bool()) == Some(true) {
        "pending-hitl".to_string()
    } else if payload.get("autonomy").and_then(|v| v.as_str()) == Some("notify-hold") {
        "notify-hold".to_string()
    } else if payload.get("policy_tier").and_then(|v| v.as_str()) == Some("observe")
        || payload.get("verdict").and_then(|v| v.as_str()) == Some("aman")
    {
        "observed".to_string()
    } else {
        "alerted".to_string()
    };

    let mut out = json!({
        "ts": ts,
        "agent": agent,
        "agent_id": agent_id,
        "path": path,
        "hash": hash,
        "severity": severity,
        "status": status,
        "ai": ai,
        "url": url,
        "verdict": verdict,
        "rule_id": rule_id,
        "rule_desc": rule_desc,
    });
    if let Some(rl) = payload.get("rule_level").filter(|v| !v.is_null()) {
        out["rule_level"] = rl.clone();
    }
    if let Some(sc) = payload.get("syscheck").filter(|v| v.is_object()) {
        out["syscheck"] = sc.clone();
    }
    out
}

#[async_trait::async_trait]
impl NodeExecutor for SoarFleetNode {
    async fn process(&self, msg: FlowMessage) -> Z8Result<Vec<FlowMessage>> {
        let fleet = resolve_fleet_url(&self.fleet_url);
        let fleet_tok = resolve_trusted_token(
            &fleet,
            &resolve_fleet_url(""),
            &["FLEET_COMMAND_TOKEN"],
        );
        let al_url = resolve_alert_log_url(&self.alert_log_url);
        let al_tok = resolve_trusted_token(
            &al_url,
            &resolve_alert_log_url(""),
            &["ALERT_LOG_TOKEN"],
        );
        let mut out = msg.payload.clone();

        match self.operation.as_str() {
            "log_event" => {
                if self.dry_run {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("fleet_logged".into(), json!(true));
                    }
                    return Ok(vec![msg.derive(msg.source_node, "output", out)]);
                }
                let log_body = build_webhook_log_payload(&msg.payload);
                let res = http_json(
                    Method::POST,
                    &format!("{fleet}/webhook-log"),
                    fleet_tok.as_deref(),
                    &[],
                    Some(&log_body),
                    8000,
                )
                .await;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert(
                        "fleet_logged".into(),
                        json!(matches!(res, Ok((200..=299, _)))),
                    );
                }
                Ok(vec![msg.derive(msg.source_node, "output", out)])
            }
            "quarantine" => {
                let sys_file = msg
                    .payload
                    .get("is_system_file")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if sys_file {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert(
                            "fleet_quarantine".into(),
                            json!({ "attempted": false, "result": "skipped-system-file" }),
                        );
                    }
                    return Ok(vec![msg.derive(msg.source_node, "output", out)]);
                }
                let agent_id = msg
                    .payload
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("000");
                let filepath = msg
                    .payload
                    .get("filepath")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let cmd_body = json!({
                    "agent_id": agent_id,
                    "action": "quarantine",
                    "target": filepath,
                    "by": "soar-flow-auto-ar",
                });
                let fq = if self.dry_run {
                    json!({ "attempted": true, "result": "queued", "dry_run": true, "body": cmd_body })
                } else {
                    match http_json(
                        Method::POST,
                        &format!("{fleet}/api/commands"),
                        fleet_tok.as_deref(),
                        &[],
                        Some(&cmd_body),
                        15000,
                    )
                    .await
                    {
                        Ok((200..=299, detail)) => {
                            json!({ "attempted": true, "result": "queued", "detail": detail })
                        }
                        Ok((st, detail)) => {
                            json!({ "attempted": true, "result": "failed", "status": st, "detail": detail })
                        }
                        Err(e) => json!({ "attempted": true, "result": "failed", "error": e }),
                    }
                };
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("fleet_quarantine".into(), fq);
                }
                Ok(vec![msg.derive(msg.source_node, "output", out)])
            }
            "sinkhole" => {
                let raw_target = first_non_blank(&msg.payload, &["domain", "url"]);
                match extract_valid_domain(&raw_target) {
                    Err(reason) => {
                        if let Some(obj) = out.as_object_mut() {
                            obj.insert(
                                "fleet_sinkhole".into(),
                                json!({ "attempted": false, "result": "skipped", "reason": reason }),
                            );
                        }
                        Ok(vec![msg.derive(msg.source_node, "output", out)])
                    }
                    Ok(domain) => {
                        let agent_id = msg
                            .payload
                            .get("agent_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("000");
                        let cmd_body = json!({
                            "agent_id": agent_id,
                            "action": "sinkhole",
                            "target": domain,
                            "by": "soar-flow-auto-ar",
                        });
                        let res = if self.dry_run {
                            json!({ "attempted": true, "result": "queued", "dry_run": true, "body": cmd_body })
                        } else {
                            match http_json(
                                Method::POST,
                                &format!("{fleet}/api/commands"),
                                fleet_tok.as_deref(),
                                &[],
                                Some(&cmd_body),
                                15000,
                            )
                            .await
                            {
                                Ok((200..=299, detail)) => {
                                    json!({ "attempted": true, "result": "queued", "detail": detail })
                                }
                                Ok((st, detail)) => {
                                    json!({ "attempted": true, "result": "failed", "status": st, "detail": detail })
                                }
                                Err(e) => {
                                    json!({ "attempted": true, "result": "failed", "error": e })
                                }
                            }
                        };
                        if let Some(obj) = out.as_object_mut() {
                            obj.insert("fleet_sinkhole".into(), res);
                        }
                        Ok(vec![msg.derive(msg.source_node, "output", out)])
                    }
                }
            }
            "register_pending" => {
                let sev = msg
                    .payload
                    .get("severity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("INFO")
                    .to_ascii_uppercase();
                let is_hitl = msg
                    .payload
                    .get("needs_decision")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let tier = msg
                    .payload
                    .get("policy_tier")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let key = msg
                    .payload
                    .get("decision_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let target = first_non_blank(&msg.payload, &["filepath", "url"]);

                let mut canonical_did: Option<Value> = None;
                let regist = if !is_hitl && (sev == "INFO" || tier == "observe") {
                    json!({ "attempted": false, "result": "skipped-info-observe" })
                } else if key.is_empty() || target.is_empty() {
                    json!({ "attempted": false, "result": "skipped-tanpa-target" })
                } else if self.dry_run {
                    json!({ "attempted": true, "dry_run": true })
                } else {
                    let rec = json!({
                        "hash": key,
                        "agent_id": msg.payload.get("agent_id").cloned().unwrap_or(json!("000")),
                        "agent_name": msg.payload.get("agent_name").cloned().unwrap_or(json!("")),
                        "filepath": target,
                        "filename": msg.payload.get("filename").cloned().unwrap_or(json!("")),
                        "severity": sev,
                        "tier": tier,
                        "action_kind": msg.payload.get("action_kind").cloned().unwrap_or(json!("")),
                        "hitl": is_hitl,
                        "deadline_secs": if is_hitl { msg.payload.get("hitl_deadline_secs").and_then(|v| v.as_u64()).unwrap_or(900) } else { 0 },
                        "title": msg.payload.get("alert_title").cloned().unwrap_or(json!("SOAR Alert")),
                        "workflow": msg.payload.get("workflow").cloned().unwrap_or(json!("SOAR Flow")),
                    });
                    match http_json(
                        Method::POST,
                        &format!("{al_url}/decision/pending"),
                        al_tok.as_deref(),
                        &[],
                        Some(&rec),
                        5000,
                    )
                    .await
                    {
                        Ok((200..=299, r)) => {
                            if let Some(d) = r.get("did").filter(|v| v.as_str().is_some_and(|s| !s.is_empty())) {
                                canonical_did = Some(d.clone());
                            }
                            json!({ "attempted": true, "result": r })
                        }
                        Ok((st, r)) => {
                            json!({ "attempted": true, "result": "failed", "status": st, "detail": r })
                        }
                        Err(e) => json!({ "attempted": true, "result": "failed", "error": e }),
                    }
                };

                if let Some(obj) = out.as_object_mut() {
                    obj.insert("decision_registry".into(), regist);
                    if let Some(d) = canonical_did {
                        obj.insert("did".into(), d);
                    }
                }
                Ok(vec![msg.derive(msg.source_node, "output", out)])
            }
            "resolve_decision" => {
                if msg.payload.get("recognized").and_then(|v| v.as_bool()) == Some(false) {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("resolve_error".into(), json!("unrecognized callback action"));
                    }
                    return Ok(vec![msg.derive(msg.source_node, "error", out)]);
                }
                let did = msg
                    .payload
                    .get("did")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let agent_id_hint = msg
                    .payload
                    .get("agentId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let action = msg
                    .payload
                    .get("registryAction")
                    .and_then(|v| v.as_str())
                    .unwrap_or("false_positive");
                let analyst = msg
                    .payload
                    .get("analyst")
                    .and_then(|v| v.as_str())
                    .unwrap_or("analis");

                let (resolve_ok, reg) = if self.dry_run {
                    (true, json!({ "ok": true, "found": true }))
                } else if did.is_empty() {
                    (false, json!({ "ok": false, "found": false, "error": "missing decision id" }))
                } else {
                    match http_json(
                        Method::POST,
                        &format!("{al_url}/decision/resolve"),
                        al_tok.as_deref(),
                        &[],
                        Some(&json!({ "hash": did, "agent_id": agent_id_hint, "action": action, "by": analyst })),
                        5000,
                    )
                    .await
                    {
                        Ok((200..=299, r)) => {
                            let accepted = r.get("ok").and_then(|v| v.as_bool()) != Some(false);
                            (accepted, r)
                        }
                        Ok((st, r)) => (
                            false,
                            json!({ "ok": false, "found": false, "status": st, "detail": r }),
                        ),
                        Err(e) => (false, json!({ "ok": false, "found": false, "error": e })),
                    }
                };

                if !resolve_ok {
                    let err_reason = reg
                        .get("error")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                        .unwrap_or_else(|| "keputusan tidak ditemukan atau kedaluwarsa".to_string());
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("registry".into(), reg);
                        obj.insert("resolve_error".into(), json!(err_reason));
                        obj.insert("filePath".into(), json!(""));
                        obj.insert("decision_action".into(), json!(""));
                    }
                    return Ok(vec![msg.derive(msg.source_node, "error", out)]);
                }

                if reg.get("duplicate").and_then(|v| v.as_bool()) == Some(true) {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("duplicate".into(), json!(true));
                        obj.insert("registry".into(), reg);
                        obj.insert("decision_action".into(), json!(action));
                    }
                    return Ok(vec![msg.derive(msg.source_node, "empty", out)]);
                }

                let file_path = reg
                    .get("filepath")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| msg.payload.get("filePath").and_then(|v| v.as_str()))
                    .unwrap_or("")
                    .to_string();
                let is_phish = msg
                    .payload
                    .get("isPhishing")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let url_str = msg
                    .payload
                    .get("url")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(if is_phish { &file_path } else { "" })
                    .to_string();
                let agent_id = reg
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| msg.payload.get("agentId").and_then(|v| v.as_str()))
                    .unwrap_or("000")
                    .to_string();
                let do_block = msg
                    .payload
                    .get("doBlock")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let mut fleet_logged = false;
                if !self.dry_run && !do_block {
                    let agent_display = reg
                        .get("agent_name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&agent_id);
                    let log_body = json!({
                        "agent_id": agent_id,
                        "agent": agent_display,
                        "path": if is_phish { url_str.clone() } else { file_path.clone() },
                        "url": if is_phish { url_str.clone() } else { String::new() },
                        "hash": reg.get("hash").cloned().unwrap_or(json!("")),
                        "severity": reg.get("severity").cloned().unwrap_or(json!("INFO")),
                        "status": msg.payload.get("logStatus").cloned().unwrap_or(json!("analyst-fp")),
                        "by": analyst,
                        "action": action,
                        "ai": format!("keputusan analis via Telegram ({analyst})"),
                    });
                    fleet_logged = matches!(
                        http_json(
                            Method::POST,
                            &format!("{fleet}/webhook-log"),
                            fleet_tok.as_deref(),
                            &[],
                            Some(&log_body),
                            5000,
                        )
                        .await,
                        Ok((200..=299, _))
                    );
                }

                if let Some(obj) = out.as_object_mut() {
                    obj.insert("filePath".into(), json!(file_path));
                    obj.insert("url".into(), json!(url_str));
                    obj.insert("agentId".into(), json!(agent_id));
                    obj.insert("registry".into(), reg);
                    obj.insert("decision_action".into(), json!(action));
                    obj.insert("fleet_logged".into(), json!(fleet_logged));
                }
                Ok(vec![msg.derive(msg.source_node, "output", out)])
            }
            "check_overdue" => {
                if self.dry_run {
                    return Ok(vec![msg.derive(
                        msg.source_node,
                        "empty",
                        json!({ "items": [], "count": 0 }),
                    )]);
                }
                let resp = match http_json(
                    Method::GET,
                    &format!("{al_url}/decision/pending?overdue=1&limit=20"),
                    al_tok.as_deref(),
                    &[],
                    None,
                    8000,
                )
                .await
                {
                    Ok((200..=299, r)) => r,
                    Ok((st, _)) => {
                        return Ok(vec![msg.derive(
                            msg.source_node,
                            "error",
                            json!({ "error": format!("alert-log overdue lookup returned HTTP {st}") }),
                        )]);
                    }
                    Err(e) => {
                        return Ok(vec![msg.derive(
                            msg.source_node,
                            "error",
                            json!({ "error": format!("alert-log overdue lookup failed: {e}") }),
                        )]);
                    }
                };
                let raw_items = resp
                    .get("items")
                    .or_else(|| resp.get("pending"))
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let items: Vec<Value> = raw_items
                    .into_iter()
                    .filter(|it| {
                        let hitl = it.get("hitl").and_then(|v| v.as_bool()) == Some(true);
                        let sev = it
                            .get("severity")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_ascii_uppercase();
                        let st = it
                            .get("status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("pending");
                        hitl && !sev.is_empty() && sev != "INFO" && st == "pending"
                    })
                    .collect();

                if items.is_empty() {
                    return Ok(vec![msg.derive(
                        msg.source_node,
                        "empty",
                        json!({ "items": [], "count": 0 }),
                    )]);
                }
                let count = items.len();
                let summary_lines: Vec<String> = items
                    .iter()
                    .take(10)
                    .enumerate()
                    .map(|(i, it)| {
                        let target = it
                            .get("filename")
                            .or_else(|| it.get("filepath"))
                            .or_else(|| it.get("hash"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("-");
                        let agent = it
                            .get("agent_name")
                            .or_else(|| it.get("agent_id"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("-");
                        let sev = it
                            .get("severity")
                            .and_then(|v| v.as_str())
                            .unwrap_or("-");
                        format!("{}. [{}] {} ({})", i + 1, sev, target, agent)
                    })
                    .collect();
                let esc_text = format!(
                    "ESKALASI SLA HITL ({count} keputusan lewat batas waktu)\n{}",
                    summary_lines.join("\n")
                );
                Ok(vec![msg.derive(
                    msg.source_node,
                    "output",
                    json!({ "items": items, "count": count, "escalation_text": esc_text }),
                )])
            }
            "mark_escalated" => {
                let items = msg
                    .payload
                    .get("items")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let mut escalated_count: usize = 0;
                let mut failed_ids: Vec<String> = Vec::new();
                let mut skipped_count: usize = 0;

                if self.dry_run {
                    for it in &items {
                        let hash = it
                            .get("did")
                            .or_else(|| it.get("hash"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim();
                        if hash.is_empty() {
                            skipped_count += 1;
                        } else {
                            escalated_count += 1;
                        }
                    }
                } else {
                    for it in &items {
                        let hash = it
                            .get("did")
                            .or_else(|| it.get("hash"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim();
                        let agent_id = it.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
                        if hash.is_empty() {
                            skipped_count += 1;
                            continue;
                        }
                        match http_json(
                            Method::POST,
                            &format!("{al_url}/decision/escalate"),
                            al_tok.as_deref(),
                            &[],
                            Some(&json!({ "hash": hash, "agent_id": agent_id })),
                            5000,
                        )
                        .await
                        {
                            Ok((200..=299, _)) => escalated_count += 1,
                            _ => failed_ids.push(hash.to_string()),
                        }
                    }
                }
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("escalated".into(), json!(failed_ids.is_empty()));
                    obj.insert("escalated_count".into(), json!(escalated_count));
                    obj.insert("failed_ids".into(), json!(failed_ids));
                    obj.insert("skipped_count".into(), json!(skipped_count));
                }
                let port = if failed_ids.is_empty() { "output" } else { "error" };
                Ok(vec![msg.derive(msg.source_node, port, out)])
            }
            "execute_callback_ar" => {
                let action_raw = msg
                    .payload
                    .get("decision_action")
                    .or_else(|| msg.payload.get("registryAction"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let cb_action = msg
                    .payload
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let is_domain =
                    cb_action == "pblk" || action_raw == "block" || action_raw == "sinkhole";
                let is_quarantine =
                    !is_domain && (action_raw == "quarantine" || action_raw == "isolate");

                let raw_target = if is_domain {
                    first_non_blank(&msg.payload, &["url", "filePath"])
                } else {
                    first_non_blank(&msg.payload, &["filePath"])
                };
                let agent_id_raw = msg
                    .payload
                    .get("agentId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("001");
                let agent_id = format!("{:0>3}", agent_id_raw);

                if (!is_domain && !is_quarantine) || raw_target.is_empty() {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("status".into(), json!("tanpa-ar"));
                        obj.insert("command".into(), Value::Null);
                        obj.insert("arg".into(), Value::Null);
                    }
                    return Ok(vec![msg.derive(msg.source_node, "output", out)]);
                }

                if is_quarantine
                    && (msg.payload.get("is_system_file").and_then(|v| v.as_bool()) == Some(true)
                        || is_system_file_path(&raw_target))
                {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("status".into(), json!("skipped-system-file"));
                        obj.insert("command".into(), json!("!quarantine-file"));
                        obj.insert("arg".into(), json!(raw_target));
                    }
                    return Ok(vec![msg.derive(msg.source_node, "output", out)]);
                }

                let arg = if is_domain {
                    match extract_valid_domain(&raw_target) {
                        Ok(d) => d,
                        Err(reason) => {
                            if let Some(obj) = out.as_object_mut() {
                                obj.insert("status".into(), json!("gagal"));
                                obj.insert("command".into(), json!("!block-domain"));
                                obj.insert("detail".into(), json!(reason));
                            }
                            return Ok(vec![msg.derive(msg.source_node, "error", out)]);
                        }
                    }
                } else {
                    raw_target
                };

                let fleet_action = if is_domain { "sinkhole" } else { "quarantine" };
                let analyst = msg
                    .payload
                    .get("analyst")
                    .and_then(|v| v.as_str())
                    .unwrap_or("analyst");
                let actor: String = format!("telegram-hitl:{analyst}").chars().take(64).collect();
                let status_str = if self.dry_run {
                    "diantrekan-fleet"
                } else {
                    match http_json(
                        Method::POST,
                        &format!("{fleet}/api/commands"),
                        fleet_tok.as_deref(),
                        &[],
                        Some(&json!({
                            "agent_id": agent_id,
                            "action": fleet_action,
                            "target": arg,
                            "by": actor,
                        })),
                        10000,
                    )
                    .await
                    {
                        Ok((200..=299, r))
                            if r.get("status").and_then(|v| v.as_str()) == Some("queued")
                                || r.get("ok").and_then(|v| v.as_bool()) == Some(true) =>
                        {
                            "diantrekan-fleet"
                        }
                        _ => "gagal",
                    }
                };

                if !self.dry_run {
                    let reg = msg.payload.get("registry").unwrap_or(&Value::Null);
                    let agent_display = reg
                        .get("agent_name")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&agent_id);
                    let log_status = if status_str == "gagal" {
                        "ar-failed"
                    } else if is_domain {
                        "analyst-sinkhole"
                    } else {
                        "analyst-quarantine"
                    };
                    let log_body = json!({
                        "agent_id": agent_id,
                        "agent": agent_display,
                        "path": if is_domain { first_non_blank(&msg.payload, &["url", "filePath"]) } else { arg.clone() },
                        "url": if is_domain { first_non_blank(&msg.payload, &["url"]) } else { String::new() },
                        "hash": reg.get("hash").cloned().unwrap_or(json!("")),
                        "severity": reg.get("severity").cloned().unwrap_or(json!("INFO")),
                        "status": log_status,
                        "by": actor,
                        "action": fleet_action,
                        "ai": format!("keputusan analis via Telegram ({analyst}): {status_str}"),
                    });
                    let _ = http_json(
                        Method::POST,
                        &format!("{fleet}/webhook-log"),
                        fleet_tok.as_deref(),
                        &[],
                        Some(&log_body),
                        5000,
                    )
                    .await;
                }

                if let Some(obj) = out.as_object_mut() {
                    obj.insert("status".into(), json!(status_str));
                    obj.insert(
                        "command".into(),
                        json!(if is_domain {
                            "!block-domain"
                        } else {
                            "!quarantine-file"
                        }),
                    );
                    obj.insert("arg".into(), json!(arg));
                    obj.insert("agentId".into(), json!(agent_id));
                }
                let port = if status_str == "gagal" {
                    "error"
                } else {
                    "output"
                };
                Ok(vec![msg.derive(msg.source_node, port, out)])
            }
            _ => Ok(vec![msg.derive(msg.source_node, "output", out)]),
        }
    }

    async fn configure(&mut self, config: Value) -> Z8Result<()> {
        configure_fields!(config, self,
            "name" => name: str,
            "operation" => operation: str_lower,
            "fleetUrl" => fleet_url: str,
            "alertLogUrl" => alert_log_url: str,
            "dryRun" => dry_run: bool,
        );
        Ok(())
    }

    async fn validate(&self) -> Z8Result<()> {
        require_one_of(
            &self.operation,
            &[
                "log_event",
                "quarantine",
                "sinkhole",
                "register_pending",
                "resolve_decision",
                "check_overdue",
                "mark_escalated",
                "execute_callback_ar",
            ],
            "Invalid soar-fleet-action operation",
        )
    }

    fn node_type(&self) -> &str {
        "soar-fleet-action"
    }
}

node_factory!(SoarFleetNodeFactory, SoarFleetNode, "soar-fleet-action", {
    name: "SOAR Fleet Action".to_string(),
    operation: "log_event".to_string(),
    fleet_url: String::new(),
    alert_log_url: String::new(),
    dry_run: false
});

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn validates_sinkhole_domains_and_blocks_protected_or_ip() {
        assert_eq!(
            extract_valid_domain("https://evil-phish.invalid/login").unwrap(),
            "evil-phish.invalid"
        );
        assert!(extract_valid_domain("https://192.168.1.50/bin").is_err());
        assert!(extract_valid_domain("https://api.github.com/repo").is_err());
        assert!(extract_valid_domain("http://localhost:8080/x").is_err());
    }

    #[tokio::test]
    async fn quarantine_skips_system_files_and_dry_run_callback_works() {
        let q_node = SoarFleetNode {
            name: "q".into(),
            operation: "quarantine".into(),
            fleet_url: String::new(),
            alert_log_url: String::new(),
            dry_run: true,
        };
        let sys_msg = FlowMessage::new(
            Uuid::now_v7(),
            "auto",
            json!({ "is_system_file": true, "filepath": "/etc/hosts", "agent_id": "010" }),
            Uuid::now_v7(),
        );
        let out = q_node.process(sys_msg).await.unwrap();
        assert_eq!(out[0].payload["fleet_quarantine"]["result"], "skipped-system-file");

        let cb_node = SoarFleetNode {
            name: "cb".into(),
            operation: "execute_callback_ar".into(),
            fleet_url: String::new(),
            alert_log_url: String::new(),
            dry_run: true,
        };
        let cb_msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({
                "action": "pblk",
                "decision_action": "sinkhole",
                "url": "https://evil-login.invalid/auth",
                "agentId": "3",
                "analyst": "Ravi"
            }),
            Uuid::now_v7(),
        );
        let cb_out = cb_node.process(cb_msg).await.unwrap();
        assert_eq!(cb_out[0].source_port, "output");
        assert_eq!(cb_out[0].payload["status"], "diantrekan-fleet");
        assert_eq!(cb_out[0].payload["command"], "!block-domain");
        assert_eq!(cb_out[0].payload["arg"], "evil-login.invalid");
        assert_eq!(cb_out[0].payload["agentId"], "003");

        let cb_sys_msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({
                "action": "q",
                "decision_action": "quarantine",
                "filePath": "/etc/hosts",
                "agentId": "010",
                "analyst": "Ravi"
            }),
            Uuid::now_v7(),
        );
        let cb_sys_out = cb_node.process(cb_sys_msg).await.unwrap();
        assert_eq!(cb_sys_out[0].source_port, "output");
        assert_eq!(cb_sys_out[0].payload["status"], "skipped-system-file");
    }

    #[tokio::test]
    async fn mark_escalated_dry_run_skips_empty_ids() {
        let esc_node = SoarFleetNode {
            name: "esc".into(),
            operation: "mark_escalated".into(),
            fleet_url: String::new(),
            alert_log_url: String::new(),
            dry_run: true,
        };
        let msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({
                "items": [
                    { "hash": "dec-1", "agent_id": "009" },
                    { "agent_id": "010" },
                    { "did": "dec-2" }
                ]
            }),
            Uuid::now_v7(),
        );
        let out = esc_node.process(msg).await.unwrap();
        assert_eq!(out[0].source_port, "output");
        assert_eq!(out[0].payload["escalated_count"], 2);
        assert_eq!(out[0].payload["skipped_count"], 1);
    }

    #[test]
    fn build_webhook_log_payload_maps_fleet_fields_and_status() {
        let mal_q = build_webhook_log_payload(&json!({
            "timestamp": "2026-12-07T03:00:00Z",
            "agent_name": "ravi-zorin",
            "agent_id": "003",
            "filepath": "/tmp/evil.exe",
            "hash": "a".repeat(64),
            "severity": "CRITICAL",
            "decision": "vt-confirmed",
            "rule_id": "100001",
            "rule_level": 12,
            "rule_description": "Malware detected",
            "ai_response": "Isolasi segera",
            "fleet_quarantine": { "result": "queued" },
            "syscheck": { "size_after": "1024" }
        }));
        assert_eq!(mal_q["agent"], "ravi-zorin");
        assert_eq!(mal_q["path"], "/tmp/evil.exe");
        assert_eq!(mal_q["ai"], "Isolasi segera");
        assert_eq!(mal_q["rule_desc"], "Malware detected");
        assert_eq!(mal_q["status"], "quarantined");
        assert_eq!(mal_q["syscheck"]["size_after"], "1024");

        let sys = build_webhook_log_payload(&json!({
            "agent_name": "ravi-debian",
            "agent_id": "010",
            "filepath": "/etc/hosts",
            "autonomy": "notify-hold",
            "fleet_quarantine": { "result": "skipped-system-file" }
        }));
        assert_eq!(sys["status"], "notify-hold");

        let ph = build_webhook_log_payload(&json!({
            "agent_name": "ravi-zorin",
            "agent_id": "003",
            "url": "https://evil.invalid/login",
            "verdict": "malicious",
            "fleet_sinkhole": { "result": "queued" }
        }));
        assert_eq!(ph["path"], "https://evil.invalid/login");
        assert_eq!(ph["status"], "sinkholed");
        assert_eq!(ph["verdict"], "malicious");
    }
}
