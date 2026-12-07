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

pub fn format_alert_message(payload: &Value) -> String {
    if let Some(m) = payload.get("message").and_then(|v| v.as_str()) {
        if !m.trim().is_empty() {
            return m.to_string();
        }
    }
    if payload.get("agent_id").is_none() {
        if let Some(err) = payload.get("error").and_then(|v| v.as_str()) {
            if !err.trim().is_empty() {
                return format!("ALERT SISTEM SOAR: {}", err.trim());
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
    let ai = payload
        .get("ai_response")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let reason = payload
        .get("policy_reason")
        .or_else(|| payload.get("decision_reason"))
        .and_then(|v| v.as_str())
        .unwrap_or("-");

    if payload.get("url").is_some_and(|v| v.as_str().is_some_and(|s| !s.is_empty()))
        && payload.get("hash").is_none_or(|v| v.is_null())
    {
        let url = payload.get("url").and_then(|v| v.as_str()).unwrap_or("-");
        let gsb = payload.get("gsb_text").and_then(|v| v.as_str()).unwrap_or("-");
        let us = payload.get("us_text").and_then(|v| v.as_str()).unwrap_or("-");
        return format!(
            "ALERT PHISHING - {sev}\nAgent: {agent}\nURL: {url}\nGSB: {gsb} | URLScan: {us}\nAlasan keputusan: {reason}\nAnalisis AI: {ai}"
        );
    }

    let file = payload.get("filename").and_then(|v| v.as_str()).unwrap_or("-");
    let path = payload.get("filepath").and_then(|v| v.as_str()).unwrap_or("-");
    let det = payload
        .get("detection_ratio")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    format!(
        "ALERT MALWARE - {sev}\nAgent: {agent}\nFile: {file}\nPath: {path}\nDeteksi: {det}\nAlasan keputusan: {reason}\nAnalisis AI: {ai}"
    )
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
                let text = format_alert_message(&msg.payload);
                (
                    "sendMessage",
                    json!({
                        "chat_id": default_chat_id,
                        "text": text,
                        "disable_notification": true,
                    }),
                )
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
                let text = format_alert_message(&msg.payload);
                let silent = msg
                    .payload
                    .get("silent")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let mut body = json!({
                    "chat_id": default_chat_id,
                    "text": text,
                    "disable_notification": silent,
                });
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
}
