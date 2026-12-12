//! SOAR Telegram HITL node (`soar-telegram-hitl`).
//!
//! Handles Telegram HITL notifications with inline approval keyboards,
//! callback query parsing, callback answering, message editing, and SLA
//! escalation notices, with audit logging to `alert-log`.

use std::sync::LazyLock;

use chrono::{FixedOffset, Utc};
use regex::Regex;
use reqwest::Method;
use serde_json::{json, Value};

use super::soar_common::{
    env_non_empty, http_json, resolve_alert_log_url, resolve_trusted_token, sanitize_diagnostic,
    unwrap_trigger_body,
};
use crate::configure_fields;
use crate::engine::NodeExecutor;
use crate::error::Z8Result;
use crate::message::FlowMessage;
use crate::node_factory;
use crate::utils::node_helpers::require_one_of;

static PATH_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Path:\s*(.+)").unwrap());
static FILE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"File:\s*(.+)").unwrap());
static HASH_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)([a-f0-9]{64})").unwrap());
static URL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)URL:\*?\s*(\S+)").unwrap());
static MD_ESC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\\([_*\[\]()~`>#+\-=|{}.!])").unwrap());

pub struct SoarTelegramNode {
    name: String,
    operation: String,
    bot_token: String,
    chat_id: String,
    alert_log_url: String,
    dry_run: bool,
}

fn unescape_md(s: &str) -> String {
    let unescaped = MD_ESC_RE.replace_all(s, "$1");
    unescaped
        .trim_matches(|c: char| c == '*' || c == '`' || c.is_whitespace())
        .to_string()
}

pub fn parse_telegram_callback(raw: &Value) -> Value {
    let body = unwrap_trigger_body(raw);
    let cq = body.get("callback_query").unwrap_or(&Value::Null);
    let data = cq.get("data").and_then(|v| v.as_str()).unwrap_or("");
    let parts: Vec<&str> = data.split(':').collect();
    let action = parts.first().copied().unwrap_or("");
    let agent_id = parts.get(1).copied().filter(|s| !s.is_empty()).unwrap_or("000");
    let did = if parts.len() > 2 {
        parts[2..].join(":")
    } else {
        String::new()
    };

    let msg_obj = cq.get("message").unwrap_or(&Value::Null);
    let text = msg_obj.get("text").and_then(|v| v.as_str()).unwrap_or("");

    let file_path = PATH_RE
        .captures(text)
        .and_then(|c| c.get(1))
        .map(|m| unescape_md(m.as_str()))
        .unwrap_or_default();
    let file_name = FILE_RE
        .captures(text)
        .and_then(|c| c.get(1))
        .map(|m| unescape_md(m.as_str()))
        .unwrap_or_default();
    let hash = HASH_RE
        .captures(text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    let url_clean = URL_RE
        .captures(text)
        .and_then(|c| c.get(1))
        .map(|m| unescape_md(m.as_str()))
        .unwrap_or_default();

    let recognized = matches!(action, "q" | "iso" | "pblk" | "a" | "f" | "pign" | "ign");
    let is_phishing = action == "pblk" || action == "pign";
    let do_block = action == "q" || action == "iso" || action == "pblk";
    let registry_action = match action {
        "q" | "iso" => "quarantine",
        "pblk" => "sinkhole",
        "a" => "acknowledged",
        "f" | "pign" | "ign" => "false_positive",
        _ => "unknown",
    };
    let log_status = match action {
        "q" | "iso" => "analyst-quarantine",
        "pblk" => "analyst-sinkhole",
        "a" => "analyst-ack",
        "f" | "pign" | "ign" => "analyst-fp",
        _ => "unknown",
    };

    let wita = FixedOffset::east_opt(8 * 3600).unwrap();
    let decided_at = Utc::now()
        .with_timezone(&wita)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();

    let analyst = cq
        .pointer("/from/first_name")
        .and_then(|v| v.as_str())
        .or_else(|| cq.pointer("/from/username").and_then(|v| v.as_str()))
        .unwrap_or("analis");

    json!({
        "decidedAt": decided_at,
        "action": action,
        "recognized": recognized,
        "doBlock": do_block,
        "isPhishing": is_phishing,
        "registryAction": registry_action,
        "logStatus": log_status,
        "did": did,
        "agentId": agent_id,
        "filePath": file_path,
        "fileName": file_name,
        "hash": hash,
        "url": url_clean,
        "chatId": msg_obj.pointer("/chat/id").cloned().unwrap_or(json!("")),
        "messageId": msg_obj.get("message_id").cloned().unwrap_or(json!("")),
        "callbackQueryId": cq.get("id").cloned().unwrap_or(json!("")),
        "analyst": analyst,
        "origText": text,
    })
}

pub fn build_inline_keyboard(payload: &Value) -> Option<Value> {
    let needs_decision = payload
        .get("needs_decision")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !needs_decision {
        return None;
    }

    let agent_id = payload
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("000");
    let did = payload
        .get("did")
        .and_then(|v| v.as_str())
        .or_else(|| payload.get("decision_key").and_then(|v| v.as_str()))
        .unwrap_or("");
    let action_kind = payload
        .get("action_kind")
        .and_then(|v| v.as_str())
        .unwrap_or("quarantine");

    let row = match action_kind {
        "sinkhole" => json!([
            { "text": "Blokir Domain (Sinkhole)", "callback_data": format!("pblk:{agent_id}:{did}") },
            { "text": "Abaikan (False Positive)", "callback_data": format!("pign:{agent_id}:{did}") }
        ]),
        "acknowledge" => json!([
            { "text": "Tandai Ditinjau", "callback_data": format!("a:{agent_id}:{did}") },
            { "text": "False Positive", "callback_data": format!("f:{agent_id}:{did}") }
        ]),
        _ => json!([
            { "text": "Isolasi File", "callback_data": format!("q:{agent_id}:{did}") },
            { "text": "Abaikan (False Positive)", "callback_data": format!("f:{agent_id}:{did}") }
        ]),
    };

    Some(json!({ "inline_keyboard": [row] }))
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

fn status_label_for_payload(payload: &Value) -> &'static str {
    let autonomy = payload
        .get("autonomy")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let needs_decision = payload
        .get("needs_decision")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let fq_res = payload
        .pointer("/fleet_quarantine/result")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let fs_res = payload
        .pointer("/fleet_sinkhole/result")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if autonomy == "auto" {
        if fq_res == "queued" {
            return "Karantina otomatis (antrean Fleet)";
        }
        if fs_res == "queued" || payload.get("auto_block").and_then(|v| v.as_bool()) == Some(true) {
            return "Blokir domain otomatis (sinkhole)";
        }
        if fq_res == "failed" || fs_res == "failed" {
            return "Aksi otomatis gagal (perlu cek agent)";
        }
        return "Aksi otomatis dipicu";
    }
    if needs_decision {
        return "Menunggu persetujuan analis";
    }
    if autonomy == "notify-hold" || payload.get("is_system_file").and_then(|v| v.as_bool()) == Some(true) {
        return "Ditahan (file konfigurasi sistem)";
    }
    "Observasi"
}

fn basename_of(path: &str) -> &str {
    let trimmed = path.trim();
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed)
}

fn format_agent_line(agent: &str, payload: &Value) -> String {
    let ip = payload
        .get("srcip")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0.0.0.0" && *s != agent);
    match ip {
        Some(ip) => format!("{} ({})", escape_html(agent), escape_html(ip)),
        None => escape_html(agent),
    }
}

fn status_label_with_sla(payload: &Value) -> String {
    let base = status_label_for_payload(payload);
    if payload.get("needs_decision").and_then(|v| v.as_bool()) == Some(true) {
        let secs = payload
            .get("hitl_deadline_secs")
            .and_then(|v| v.as_u64())
            .filter(|s| *s > 0)
            .unwrap_or(900);
        let mins = (secs / 60).max(1);
        format!("{base} (SLA {mins} mnt)")
    } else {
        base.to_string()
    }
}

fn format_decision_reason(raw: &str) -> String {
    let cleaned = raw.trim().replace(" -> ", "; ");
    let mut chars = cleaned.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => "-".to_string(),
    }
}

fn resolve_dashboard_url() -> Option<String> {
    env_non_empty("PUBLIC_SOAR_URL")
        .or_else(|| env_non_empty("DASHBOARD_PUBLIC_URL"))
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
}

fn malware_title_for_payload(payload: &Value) -> &'static str {
    let is_chain = payload.get("chain").is_some_and(|v| v.is_object());
    let is_sys = payload
        .get("is_system_file")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sev = payload
        .get("severity")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let decision = payload
        .get("decision")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let unknown_exec = payload
        .get("unknown_exec_review")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if is_chain {
        "RANTAI PROSES MENCURIGAKAN"
    } else if is_sys {
        "PERUBAHAN FILE KONFIGURASI SISTEM"
    } else if unknown_exec || decision == "unknown-executable" || decision == "unverified" {
        "FILE PERLU REVIEW"
    } else if sev.eq_ignore_ascii_case("INFO") || decision == "no-indicator" {
        "TANPA INDIKASI MALWARE"
    } else {
        "INDIKASI MALWARE"
    }
}

pub fn format_alert_message_with_mode(payload: &Value) -> (String, bool) {
    if let Some(m) = payload.get("message").and_then(|v| v.as_str()) {
        if !m.trim().is_empty() {
            return (m.to_string(), false);
        }
    }
    if payload.get("agent_id").is_none() {
        if let Some(err) = payload.get("error").and_then(|v| v.as_str()) {
            if !err.trim().is_empty() {
                return (
                    format!("<b>ALERT SISTEM SOAR</b>\n\n{}", escape_html(err.trim())),
                    true,
                );
            }
        }
    }

    let sev = payload
        .get("severityLabel")
        .or_else(|| payload.get("severity"))
        .and_then(|v| v.as_str())
        .unwrap_or("INFO");
    let agent = payload
        .get("agent_name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| payload.get("agent_id").and_then(|v| v.as_str()))
        .unwrap_or("unknown");
    let ai_raw = payload
        .get("ai_response")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let ai = truncate_chars(ai_raw, 1500);
    let reason_raw = payload
        .get("policy_reason")
        .or_else(|| payload.get("decision_reason"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let reason = truncate_chars(reason_raw, 300);
    let reason_fmt = format_decision_reason(&reason);
    let llm_err = payload
        .get("llm_error")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if payload.get("url").is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        && payload.get("hash").is_none_or(|v| v.is_null())
    {
        let url = truncate_chars(payload.get("url").and_then(|v| v.as_str()).unwrap_or("-"), 400);
        let gsb = payload.get("gsb_text").and_then(|v| v.as_str()).unwrap_or("-");
        let us = payload.get("us_text").and_then(|v| v.as_str()).unwrap_or("-");
        let srcip = payload
            .get("srcip")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty() && *s != "0.0.0.0");
        let auto_block = payload
            .get("auto_block")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let header = if auto_block {
            format!("<b>{} - PHISHING DIBLOKIR OTOMATIS</b>", escape_html(sev))
        } else {
            format!("<b>{} - ALERT PHISHING</b>", escape_html(sev))
        };

        let mut meta = vec![
            format!("<b>Agent:</b> {}", format_agent_line(agent, payload)),
            format!("<b>Status:</b> {}", escape_html(&status_label_with_sla(payload))),
            format!("<b>URL:</b> <code>{}</code>", escape_html(&url)),
        ];
        if let Some(ip) = srcip {
            meta.push(format!("<b>IP Sumber:</b> <code>{}</code>", escape_html(ip)));
        }
        meta.push(format!(
            "<b>GSB:</b> {} | <b>URLScan:</b> {}",
            escape_html(gsb),
            escape_html(us)
        ));

        let mut sections = vec![header, meta.join("\n")];
        let mut decision_block = format!("<b>Keputusan:</b> {}", escape_html(&reason_fmt));
        if payload.get("degraded").and_then(|v| v.as_bool()) == Some(true) {
            if let Some(dr) = payload.get("degraded_reason").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                decision_block.push_str(&format!("\n<b>Peringatan:</b> {}", escape_html(dr)));
            }
        }
        sections.push(decision_block);
        sections.push(format!("<b>Analisis AI:</b>\n{}", escape_html(&ai)));
        if let Some(dash) = resolve_dashboard_url() {
            sections.push(format!(
                "<a href=\"{}\">Buka di Dashboard</a>",
                escape_html(&dash)
            ));
        }
        if let Some(err) = llm_err {
            sections.push(format!("<b>Error AI:</b> {}", escape_html(&truncate_chars(err, 240))));
        }
        return (sections.join("\n\n"), true);
    }

    let title = malware_title_for_payload(payload);
    let header = format!("<b>{} - {}</b>", escape_html(sev), escape_html(title));

    let file = truncate_chars(
        payload.get("filename").and_then(|v| v.as_str()).unwrap_or("-"),
        180,
    );
    let path = truncate_chars(
        payload.get("filepath").and_then(|v| v.as_str()).unwrap_or("-"),
        360,
    );
    let det = payload
        .get("detection_ratio")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let vt_label = payload
        .get("vt_threat_label")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut det_display = match vt_label {
        Some(lbl) => format!("{det} ({lbl})"),
        None => det.to_string(),
    };
    if payload.get("vt_unverified").and_then(|v| v.as_bool()) == Some(true)
        && !det_display.to_ascii_lowercase().contains("unverified")
        && !det_display.to_ascii_lowercase().contains("tidak terverifikasi")
    {
        det_display.push_str(" (VT tidak terverifikasi)");
    }

    let hash_clean = payload
        .get("hash")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut meta = vec![
        format!("<b>Agent:</b> {}", format_agent_line(agent, payload)),
        format!("<b>Status:</b> {}", escape_html(&status_label_with_sla(payload))),
    ];

    let chain_opt = payload.get("chain").filter(|v| v.is_object());
    if let Some(chain) = chain_opt {
        let parent_img = chain
            .get("parentImage")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let child_img = chain
            .get("image")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&file);
        if let Some(p_img) = parent_img {
            meta.push(format!(
                "<b>Rantai:</b> <code>{} -&gt; {}</code>",
                escape_html(basename_of(p_img)),
                escape_html(basename_of(child_img))
            ));
        } else {
            meta.push(format!("<b>File:</b> <code>{}</code>", escape_html(&file)));
        }

        if let Some(p_cmd) = chain
            .get("parentCommandLine")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            meta.push(format!(
                "<b>Parent:</b> <code>{}</code>",
                escape_html(&truncate_chars(p_cmd, 200))
            ));
        }

        let cmd_opt = chain
            .get("commandLine")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(cmd) = cmd_opt {
            meta.push(format!(
                "<b>Command:</b> <code>{}</code>",
                escape_html(&truncate_chars(cmd, 240))
            ));
        } else {
            meta.push(format!("<b>Path:</b> <code>{}</code>", escape_html(&path)));
        }

        let rule_id = payload
            .get("rule_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "unknown");
        let rule_desc = payload
            .get("rule_description")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && !s.eq_ignore_ascii_case("No description")
                    && !s.eq_ignore_ascii_case("Process chain mencurigakan")
            });
        let chain_det = match (rule_id, rule_desc) {
            (Some(rid), Some(desc)) => format!("Rule {rid} ({})", truncate_chars(desc, 140)),
            _ => det_display.clone(),
        };
        if let Some(h) = hash_clean {
            meta.push(format!("<b>Hash:</b> <code>{}</code>", escape_html(h)));
        }
        meta.push(format!("<b>Deteksi:</b> {}", escape_html(&chain_det)));
    } else {
        meta.push(format!("<b>File:</b> <code>{}</code>", escape_html(&file)));
        meta.push(format!("<b>Path:</b> <code>{}</code>", escape_html(&path)));
        if let Some(h) = hash_clean {
            meta.push(format!("<b>Hash:</b> <code>{}</code>", escape_html(h)));
        }
        meta.push(format!("<b>Deteksi:</b> {}", escape_html(&det_display)));
    }

    let mut sections = vec![
        header,
        meta.join("\n"),
        format!("<b>Keputusan:</b> {}", escape_html(&reason_fmt)),
        format!("<b>Analisis AI:</b>\n{}", escape_html(&ai)),
    ];

    let is_sys = payload
        .get("is_system_file")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut links = Vec::new();
    if !is_sys {
        if let Some(h) = hash_clean.filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())) {
            links.push(format!(
                "<a href=\"https://www.virustotal.com/gui/file/{h}\">Lihat di VirusTotal</a>"
            ));
        }
    }
    if let Some(dash) = resolve_dashboard_url() {
        links.push(format!(
            "<a href=\"{}\">Buka di Dashboard</a>",
            escape_html(&dash)
        ));
    }
    if !links.is_empty() {
        sections.push(links.join(" | "));
    }
    if let Some(err) = llm_err {
        sections.push(format!("<b>Error AI:</b> {}", escape_html(&truncate_chars(err, 240))));
    }

    (sections.join("\n\n"), true)
}

pub fn format_alert_message(payload: &Value) -> String {
    format_alert_message_with_mode(payload).0
}

#[async_trait::async_trait]
impl NodeExecutor for SoarTelegramNode {
    async fn process(&self, msg: FlowMessage) -> Z8Result<Vec<FlowMessage>> {
        if self.operation == "parse_callback" {
            let parsed = parse_telegram_callback(&msg.payload);
            return Ok(vec![msg.derive(msg.source_node, "output", parsed)]);
        }

        let bot_token = if !self.bot_token.trim().is_empty() {
            self.bot_token.trim().to_string()
        } else {
            env_non_empty("TELEGRAM_BOT_TOKEN").unwrap_or_default()
        };
        let default_chat_id = if !self.chat_id.trim().is_empty() {
            self.chat_id.trim().to_string()
        } else {
            env_non_empty("TELEGRAM_CHAT_ID").unwrap_or_default()
        };

        let (tg_method, tg_body) = match self.operation.as_str() {
            "answer_callback" => {
                let cqid = msg
                    .payload
                    .get("callbackQueryId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let recognized = msg
                    .payload
                    .get("recognized")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let answer_text = if recognized {
                    "Keputusan diproses"
                } else {
                    "Aksi callback tidak dikenali"
                };
                (
                    "answerCallbackQuery",
                    json!({
                        "callback_query_id": cqid,
                        "text": answer_text,
                    }),
                )
            }
            "edit_message" => {
                let chat_id = msg
                    .payload
                    .get("chatId")
                    .cloned()
                    .filter(|v| !v.is_null() && v != "")
                    .unwrap_or_else(|| json!(default_chat_id));
                let message_id = msg.payload.get("messageId").cloned().unwrap_or(json!(0));
                let orig = msg
                    .payload
                    .get("origText")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let analyst = msg
                    .payload
                    .get("analyst")
                    .and_then(|v| v.as_str())
                    .unwrap_or("analis");
                let decided_at = msg
                    .payload
                    .get("decidedAt")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let action = msg
                    .payload
                    .get("decision_action")
                    .or_else(|| msg.payload.get("registryAction"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("selesai");
                let resolve_error = msg
                    .payload
                    .get("resolve_error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let ar_status = msg
                    .payload
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let ar_detail = msg
                    .payload
                    .get("detail")
                    .and_then(|v| v.as_str())
                    .unwrap_or("periksa fleet-monitor");
                let is_dup = msg
                    .payload
                    .get("duplicate")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                let footer = if !resolve_error.is_empty() {
                    format!("\n\nGagal memproses keputusan ({resolve_error}) oleh {analyst}")
                } else if is_dup {
                    format!("\n\nKeputusan sudah diproses sebelumnya (klik ulang oleh {analyst})")
                } else if ar_status == "gagal" {
                    format!("\n\nGagal eksekusi {action} ({ar_detail}) oleh {analyst} pada {decided_at} WITA")
                } else if ar_status == "skipped-system-file" {
                    format!("\n\nAksi {action} dilewati (file sistem dilindungi) oleh {analyst} pada {decided_at} WITA")
                } else {
                    format!("\n\nKeputusan: {action} oleh {analyst} pada {decided_at} WITA")
                };
                let footer_chars = footer.chars().count();
                let max_orig = 4096usize.saturating_sub(footer_chars);
                let orig_trimmed: String = orig.chars().take(max_orig).collect();
                let new_text = format!("{orig_trimmed}{footer}");
                (
                    "editMessageText",
                    json!({
                        "chat_id": chat_id,
                        "message_id": message_id,
                        "text": new_text,
                        "reply_markup": { "inline_keyboard": [] }
                    }),
                )
            }
            "send_info" => {
                let (text, is_html) = format_alert_message_with_mode(&msg.payload);
                let mut body = json!({
                    "chat_id": default_chat_id,
                    "text": text,
                    "disable_notification": true,
                    "disable_web_page_preview": true,
                });
                if is_html {
                    body["parse_mode"] = json!("HTML");
                }
                ("sendMessage", body)
            }
            "send_escalation" => {
                let text = msg
                    .payload
                    .get("escalation_text")
                    .or_else(|| msg.payload.get("message"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Eskalasi SLA HITL: ada keputusan analis melewati batas waktu.")
                    .to_string();
                (
                    "sendMessage",
                    json!({
                        "chat_id": default_chat_id,
                        "text": text,
                    }),
                )
            }
            _ => {
                let (text, is_html) = format_alert_message_with_mode(&msg.payload);
                let silent = msg
                    .payload
                    .get("silent")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut body = json!({
                    "chat_id": default_chat_id,
                    "text": text,
                    "disable_notification": silent,
                    "disable_web_page_preview": true,
                });
                if is_html {
                    body["parse_mode"] = json!("HTML");
                }
                if let Some(kb) = build_inline_keyboard(&msg.payload) {
                    body["reply_markup"] = kb;
                }
                ("sendMessage", body)
            }
        };

        let mut out = msg.payload.clone();
        if self.dry_run {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "telegram_result".into(),
                    json!({
                        "ok": true,
                        "dry_run": true,
                        "method": tg_method,
                        "payload": tg_body,
                    }),
                );
            }
            return Ok(vec![msg.derive(msg.source_node, "output", out)]);
        }

        if bot_token.is_empty() {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "telegram_error".into(),
                    json!("TELEGRAM_BOT_TOKEN empty"),
                );
            }
            return Ok(vec![msg.derive(msg.source_node, "error", out)]);
        }

        let tg_url = format!("https://api.telegram.org/bot{bot_token}/{tg_method}");
        let mut send_bodies = vec![tg_body.clone()];
        if tg_method == "sendMessage" {
            if let Some(full_text) = tg_body.get("text").and_then(|v| v.as_str()) {
                if full_text.chars().count() > 4096 {
                    let chunks = split_telegram_text(full_text, 4096);
                    send_bodies.clear();
                    for (idx, chunk) in chunks.iter().enumerate() {
                        let mut b = tg_body.clone();
                        b["text"] = json!(chunk);
                        if idx + 1 < chunks.len() {
                            if let Some(map) = b.as_object_mut() {
                                map.remove("reply_markup");
                            }
                        }
                        send_bodies.push(b);
                    }
                }
            }
        }

        let mut last_status: u16 = 0;
        let mut last_resp = Value::Null;
        let mut last_err: Option<String> = None;
        for b in &send_bodies {
            match http_json(Method::POST, &tg_url, None, &[], Some(b), 10000).await {
                Ok((status, resp)) => {
                    last_status = status;
                    last_resp = resp.clone();
                    let chunk_ok = (200..300).contains(&status)
                        && resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
                    if !chunk_ok {
                        last_err = Some(format!("HTTP {status}"));
                        break;
                    }
                }
                Err(e) => {
                    last_err = Some(sanitize_diagnostic(&e, &[&bot_token]));
                    break;
                }
            }
        }

        let ok = last_err.is_none() && (200..300).contains(&last_status);
        if !ok && tg_method == "editMessageText" {
            let clear_url = format!("https://api.telegram.org/bot{bot_token}/editMessageReplyMarkup");
            let clear_body = json!({
                "chat_id": tg_body["chat_id"],
                "message_id": tg_body["message_id"],
                "reply_markup": { "inline_keyboard": [] }
            });
            let _ = http_json(Method::POST, &clear_url, None, &[], Some(&clear_body), 5000).await;
        }

        if matches!(
            self.operation.as_str(),
            "send_alert" | "send_info" | "send_escalation"
        ) {
            let al_url = resolve_alert_log_url(&self.alert_log_url);
            let al_tok = resolve_trusted_token(
                &al_url,
                &resolve_alert_log_url(""),
                &["ALERT_LOG_TOKEN"],
            );
            let _ = http_json(
                Method::POST,
                &format!("{al_url}/log"),
                al_tok.as_deref(),
                &[],
                Some(&json!({
                    "ts": chrono::Utc::now().to_rfc3339(),
                    "workflow": "SOAR Flow",
                    "node": self.name,
                    "severity": msg.payload.get("severity").cloned().unwrap_or(json!("INFO")),
                    "telegram_ok": ok,
                })),
                4000,
            )
            .await;
        }

        if let Some(err) = last_err {
            if let Some(obj) = out.as_object_mut() {
                obj.insert("telegram_error".into(), json!(err));
                if !last_resp.is_null() {
                    obj.insert("telegram_result".into(), last_resp);
                }
            }
            return Ok(vec![msg.derive(msg.source_node, "error", out)]);
        }

        if let Some(obj) = out.as_object_mut() {
            obj.insert("telegram_result".into(), last_resp);
        }
        Ok(vec![msg.derive(msg.source_node, "output", out)])
    }

    async fn configure(&mut self, config: Value) -> Z8Result<()> {
        configure_fields!(config, self,
            "name" => name: str,
            "operation" => operation: str_lower,
            "botToken" => bot_token: str,
            "chatId" => chat_id: str,
            "alertLogUrl" => alert_log_url: str,
            "dryRun" => dry_run: bool,
        );
        Ok(())
    }

    async fn validate(&self) -> Z8Result<()> {
        require_one_of(
            &self.operation,
            &[
                "send_alert",
                "send_info",
                "parse_callback",
                "answer_callback",
                "edit_message",
                "send_escalation",
            ],
            "Invalid soar-telegram-hitl operation",
        )
    }

    fn node_type(&self) -> &str {
        "soar-telegram-hitl"
    }
}

fn split_telegram_text(text: &str, max_chars: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut remaining = text;
    while remaining.chars().count() > max_chars {
        let byte_limit = remaining
            .char_indices()
            .nth(max_chars)
            .map(|(idx, _)| idx)
            .unwrap_or(remaining.len());
        let slice = &remaining[..byte_limit];
        let cut = slice
            .rfind('\n')
            .or_else(|| slice.rfind(' '))
            .filter(|&p| p > 0)
            .unwrap_or(byte_limit);
        chunks.push(remaining[..cut].trim_end().to_string());
        remaining = remaining[cut..].trim_start();
    }
    if !remaining.is_empty() {
        chunks.push(remaining.to_string());
    }
    chunks
}

node_factory!(SoarTelegramNodeFactory, SoarTelegramNode, "soar-telegram-hitl", {
    name: "SOAR Telegram HITL".to_string(),
    operation: "send_alert".to_string(),
    bot_token: String::new(),
    chat_id: String::new(),
    alert_log_url: String::new(),
    dry_run: false
});

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn parses_all_callback_actions_and_unescapes_markdown() {
        let cb = parse_telegram_callback(&json!({
            "callback_query": {
                "id": "cq1",
                "from": {"first_name": "Ravi"},
                "data": "q:010:abcdef0123456789",
                "message": {
                    "message_id": 99,
                    "chat": {"id": 12345},
                    "text": "ALERT\nFile: evil\\.exe\nPath: /home/ravi/Downloads/evil\\_1\\.exe"
                }
            }
        }));
        assert_eq!(cb["action"], "q");
        assert_eq!(cb["doBlock"], true);
        assert_eq!(cb["registryAction"], "quarantine");
        assert_eq!(cb["agentId"], "010");
        assert_eq!(cb["did"], "abcdef0123456789");
        assert_eq!(cb["filePath"], "/home/ravi/Downloads/evil_1.exe");

        let ph = parse_telegram_callback(&json!({
            "callback_query": {
                "data": "pblk:003:phish:1234",
                "message": { "text": "URL: https://evil\\.invalid/login" }
            }
        }));
        assert_eq!(ph["isPhishing"], true);
        assert_eq!(ph["registryAction"], "sinkhole");
        assert_eq!(ph["url"], "https://evil.invalid/login");

        let ack = parse_telegram_callback(&json!({
            "callback_query": { "data": "a:010:chain:110001:010" }
        }));
        assert_eq!(ack["registryAction"], "acknowledged");
        assert_eq!(ack["recognized"], true);
        assert_eq!(ack["doBlock"], false);

        let unk = parse_telegram_callback(&json!({
            "callback_query": { "data": "bogus:010:deadbeef" }
        }));
        assert_eq!(unk["recognized"], false);
        assert_eq!(unk["registryAction"], "unknown");
    }

    #[tokio::test]
    async fn dry_run_builds_inline_keyboard_without_network() {
        let node = SoarTelegramNode {
            name: "tg".into(),
            operation: "send_alert".into(),
            bot_token: "dummy".into(),
            chat_id: "123".into(),
            alert_log_url: String::new(),
            dry_run: true,
        };
        let msg = FlowMessage::new(
            Uuid::now_v7(),
            "hitl",
            json!({
                "needs_decision": true,
                "action_kind": "quarantine",
                "agent_id": "010",
                "did": "deadbeef12345678",
                "filename": "tool.sh",
                "filepath": "/tmp/tool.sh",
                "severityLabel": "SEDANG",
            }),
            Uuid::now_v7(),
        );
        let out = node.process(msg).await.unwrap();
        assert_eq!(out[0].source_port, "output");
        let kb = &out[0].payload["telegram_result"]["payload"]["reply_markup"]["inline_keyboard"][0];
        assert_eq!(kb[0]["callback_data"], "q:010:deadbeef12345678");
        assert_eq!(kb[1]["callback_data"], "f:010:deadbeef12345678");
    }

    #[tokio::test]
    async fn missing_bot_token_when_not_dry_run_routes_to_error() {
        let node = SoarTelegramNode {
            name: "tg".into(),
            operation: "send_info".into(),
            bot_token: String::new(),
            chat_id: "123".into(),
            alert_log_url: String::new(),
            dry_run: false,
        };
        if env_non_empty("TELEGRAM_BOT_TOKEN").is_some() {
            return;
        }
        let msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({ "message": "info test" }),
            Uuid::now_v7(),
        );
        let out = node.process(msg).await.unwrap();
        assert_eq!(out[0].source_port, "error");
        assert_eq!(out[0].payload["telegram_error"], "TELEGRAM_BOT_TOKEN empty");
    }

    #[test]
    fn split_telegram_text_chunks_long_messages_at_char_boundaries() {
        let long = "Baris \u{00e9}satu ".repeat(600);
        let chunks = split_telegram_text(&long, 4096);
        assert!(chunks.len() >= 2);
        assert!(chunks.iter().all(|c| c.chars().count() <= 4096));
        assert_eq!(
            chunks.join(" ").split_whitespace().collect::<Vec<_>>(),
            long.split_whitespace().collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn edit_message_reports_failure_and_duplicate_states() {
        let node = SoarTelegramNode {
            name: "tg".into(),
            operation: "edit_message".into(),
            bot_token: "dummy".into(),
            chat_id: "123".into(),
            alert_log_url: String::new(),
            dry_run: true,
        };
        let fail_msg = FlowMessage::new(
            Uuid::now_v7(),
            "error",
            json!({
                "origText": "ALERT",
                "analyst": "Ravi",
                "decidedAt": "2026-12-07 11:00:00",
                "decision_action": "sinkhole",
                "status": "gagal",
                "detail": "target bukan domain valid",
                "chatId": 123,
                "messageId": 99
            }),
            Uuid::now_v7(),
        );
        let fail_out = node.process(fail_msg).await.unwrap();
        let fail_txt = fail_out[0].payload["telegram_result"]["payload"]["text"]
            .as_str()
            .unwrap();
        assert!(fail_txt.contains("Gagal eksekusi sinkhole (target bukan domain valid)"));

        let dup_msg = FlowMessage::new(
            Uuid::now_v7(),
            "empty",
            json!({
                "origText": "ALERT",
                "analyst": "Ravi",
                "duplicate": true,
                "chatId": 123,
                "messageId": 99
            }),
            Uuid::now_v7(),
        );
        let dup_out = node.process(dup_msg).await.unwrap();
        let dup_txt = dup_out[0].payload["telegram_result"]["payload"]["text"]
            .as_str()
            .unwrap();
        assert!(dup_txt.contains("sudah diproses sebelumnya"));
    }

    #[tokio::test]
    async fn format_alert_uses_structured_html_and_escapes_special_chars() {
        let node = SoarTelegramNode {
            name: "tg".into(),
            operation: "send_alert".into(),
            bot_token: "dummy".into(),
            chat_id: "123".into(),
            alert_log_url: String::new(),
            dry_run: true,
        };
        let hash = "a".repeat(64);
        let msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({
                "severity": "INFO",
                "severityLabel": "INFO",
                "decision": "no-indicator",
                "agent_name": "nixbox",
                "filename": "file_<test>&1.bin",
                "filepath": "/home/ravi/Downloads/file_<test>&1.bin",
                "hash": hash,
                "detection_ratio": "0/0",
                "policy_reason": "tanpa indikator malware: dicatat untuk observasi",
                "ai_response": "Berkas tidak menunjukkan indikasi berbahaya.",
            }),
            Uuid::now_v7(),
        );
        let out = node.process(msg).await.unwrap();
        let payload = &out[0].payload["telegram_result"]["payload"];
        assert_eq!(payload["parse_mode"], "HTML");
        assert_eq!(payload["disable_web_page_preview"], true);
        let txt = payload["text"].as_str().unwrap();
        assert!(txt.starts_with("<b>INFO - TANPA INDIKASI MALWARE</b>\n\n"));
        assert!(txt.contains("<b>Agent:</b> nixbox\n<b>Status:</b> Observasi\n"));
        assert!(txt.contains("<code>file_&lt;test&gt;&amp;1.bin</code>"));
        assert!(txt.contains("<b>Keputusan:</b> Tanpa indikator malware"));
        assert!(txt.contains("<b>Analisis AI:</b>\nBerkas tidak menunjukkan indikasi berbahaya."));
        assert!(txt.contains("https://www.virustotal.com/gui/file/"));
    }

    #[test]
    fn format_process_chain_alert_shows_parent_chain_sla_and_rule_desc() {
        let msg = json!({
            "severity": "CRITICAL",
            "severityLabel": "KRITIS",
            "agent_name": "e2e-test-win10",
            "srcip": "192.168.1.99",
            "needs_decision": true,
            "hitl_deadline_secs": 900,
            "filename": "powershell.exe",
            "filepath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "rule_id": "110002",
            "rule_description": "LOLBin PowerShell hidden encoded command spawned from cmd.exe",
            "detection_ratio": "chain rule 110002",
            "policy_reason": "rantai proses mencurigakan: binary bisa sah -> keputusan analis",
            "ai_response": "Isolasi host segera.",
            "chain": {
                "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "commandLine": "powershell.exe -NoP -W Hidden -Enc ZTJlLXRlc3Q=",
                "parentImage": "C:\\Windows\\System32\\cmd.exe",
                "parentCommandLine": "cmd.exe /c e2e-dropper.bat"
            }
        });
        let txt = format_alert_message(&msg);
        assert!(txt.contains("<b>Agent:</b> e2e-test-win10 (192.168.1.99)"));
        assert!(txt.contains("<b>Status:</b> Menunggu persetujuan analis (SLA 15 mnt)"));
        assert!(txt.contains("<b>Rantai:</b> <code>cmd.exe -&gt; powershell.exe</code>"));
        assert!(txt.contains("<b>Parent:</b> <code>cmd.exe /c e2e-dropper.bat</code>"));
        assert!(txt.contains("<b>Command:</b> <code>powershell.exe -NoP -W Hidden -Enc ZTJlLXRlc3Q=</code>"));
        assert!(!txt.contains("<b>Path:</b>"));
        assert!(txt.contains("<b>Deteksi:</b> Rule 110002 (LOLBin PowerShell hidden encoded command spawned from cmd.exe)"));
        assert!(txt.contains("<b>Keputusan:</b> Rantai proses mencurigakan: binary bisa sah; keputusan analis"));
    }

    #[test]
    fn format_malware_alert_marks_unverified_vt_and_cleans_decision_arrow() {
        let msg = json!({
            "severity": "MEDIUM",
            "severityLabel": "SEDANG",
            "decision": "unverified",
            "vt_unverified": true,
            "needs_decision": true,
            "hitl_deadline_secs": 900,
            "agent_name": "e2e-test-win10",
            "srcip": "192.168.1.99",
            "filename": "vendor-setup.exe",
            "filepath": "C:\\Users\\karyawan\\Downloads\\vendor-setup.exe",
            "hash": "b".repeat(64),
            "detection_ratio": "0/0",
            "policy_reason": "indikator lemah / belum terverifikasi -> keputusan analis",
            "ai_response": "Karantina berkas."
        });
        let txt = format_alert_message(&msg);
        assert!(txt.contains("<b>Deteksi:</b> 0/0 (VT tidak terverifikasi)"));
        assert!(txt.contains("<b>Keputusan:</b> Indikator lemah / belum terverifikasi; keputusan analis"));
        assert!(txt.contains("<b>Status:</b> Menunggu persetujuan analis (SLA 15 mnt)"));
    }

    #[tokio::test]
    async fn custom_message_keeps_plain_text_mode() {
        let node = SoarTelegramNode {
            name: "tg".into(),
            operation: "send_info".into(),
            bot_token: "dummy".into(),
            chat_id: "123".into(),
            alert_log_url: String::new(),
            dry_run: true,
        };
        let msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({ "message": "Pesan custom <tanpa> html" }),
            Uuid::now_v7(),
        );
        let out = node.process(msg).await.unwrap();
        let payload = &out[0].payload["telegram_result"]["payload"];
        assert!(payload.get("parse_mode").is_none());
        assert_eq!(payload["text"], "Pesan custom <tanpa> html");
    }
}
