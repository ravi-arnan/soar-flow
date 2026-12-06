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
    env_non_empty, http_json, resolve_alert_log_url, unwrap_trigger_body,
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

    let is_phishing = action == "pblk" || action == "pign";
    let do_block = action == "q" || action == "iso" || action == "pblk";
    let registry_action = match action {
        "q" | "iso" => "quarantine",
        "pblk" => "sinkhole",
        "a" => "acknowledged",
        _ => "false_positive",
    };
    let log_status = match action {
        "q" | "iso" => "analyst-quarantine",
        "pblk" => "analyst-sinkhole",
        "a" => "analyst-ack",
        _ => "analyst-fp",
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
                (
                    "answerCallbackQuery",
                    json!({
                        "callback_query_id": cqid,
                        "text": "Keputusan diproses",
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
                    .and_then(|v| v.as_str())
                    .unwrap_or("selesai");
                let new_text = format!(
                    "{orig}\n\nKeputusan: {action} oleh {analyst} pada {decided_at} WITA"
                );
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
        if self.dry_run || bot_token.is_empty() {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "telegram_result".into(),
                    json!({
                        "ok": self.dry_run,
                        "dry_run": self.dry_run,
                        "method": tg_method,
                        "payload": tg_body,
                        "skipped_reason": if self.dry_run { Value::Null } else { json!("TELEGRAM_BOT_TOKEN empty") }
                    }),
                );
            }
            return Ok(vec![msg.derive(msg.source_node, "output", out)]);
        }

        let tg_url = format!("https://api.telegram.org/bot{bot_token}/{tg_method}");
        match http_json(Method::POST, &tg_url, None, &[], Some(&tg_body), 10000).await {
            Ok((status, resp)) => {
                let ok = (200..300).contains(&status)
                    && resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
                if matches!(
                    self.operation.as_str(),
                    "send_alert" | "send_info" | "send_escalation"
                ) {
                    let al_url = resolve_alert_log_url(&self.alert_log_url);
                    let al_tok = env_non_empty("ALERT_LOG_TOKEN");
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
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("telegram_result".into(), resp);
                }
                let port = if ok { "output" } else { "error" };
                Ok(vec![msg.derive(msg.source_node, port, out)])
            }
            Err(e) => {
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("telegram_error".into(), json!(e));
                }
                Ok(vec![msg.derive(msg.source_node, "error", out)])
            }
        }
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
        assert_eq!(ack["doBlock"], false);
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
}
