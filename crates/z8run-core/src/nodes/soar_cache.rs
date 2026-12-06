//! SOAR Threat Intel Cache node (`soar-intel-cache`).
//!
//! Replaces n8n's `$getWorkflowStaticData('global')` with explicit cache lookup/store
//! calls to `fleet-monitor` (`/api/vt-cache/lookup`, `/api/vt-cache/store`, `/api/seen`).

use reqwest::Method;
use serde_json::{json, Value};

use super::soar_common::{env_non_empty, http_json, resolve_fleet_url};
use crate::configure_fields;
use crate::engine::NodeExecutor;
use crate::error::Z8Result;
use crate::message::FlowMessage;
use crate::node_factory;
use crate::utils::node_helpers::require_one_of;

pub struct SoarCacheNode {
    name: String,
    operation: String,
    window_secs: u64,
    fleet_url: String,
}

pub fn is_valid_hash(hash: &str) -> bool {
    let h = hash.trim();
    matches!(h.len(), 32 | 40 | 64) && h.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn build_vt_store_payload(hash: &str, vt_response: &Value) -> Option<Value> {
    if !is_valid_hash(hash) {
        return None;
    }
    if let Some(stats) = vt_response.pointer("/data/attributes/last_analysis_stats") {
        let ptc = vt_response
            .pointer("/data/attributes/popular_threat_classification")
            .unwrap_or(&Value::Null);
        let threat_label: String = ptc
            .get("suggested_threat_label")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .chars()
            .take(120)
            .collect();
        let categories: Vec<String> = ptc
            .get("popular_threat_category")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|c| {
                        c.get("value")
                            .and_then(|v| v.as_str())
                            .or_else(|| c.as_str())
                            .map(|s| s.trim().to_string())
                    })
                    .filter(|s| !s.is_empty())
                    .take(10)
                    .collect()
            })
            .unwrap_or_default();

        return Some(json!({
            "hash": hash,
            "stats": {
                "malicious": stats.get("malicious").and_then(|v| v.as_u64()).unwrap_or(0),
                "suspicious": stats.get("suspicious").and_then(|v| v.as_u64()).unwrap_or(0),
                "undetected": stats.get("undetected").and_then(|v| v.as_u64()).unwrap_or(0),
                "harmless": stats.get("harmless").and_then(|v| v.as_u64()).unwrap_or(0),
                "timeout": stats.get("timeout").and_then(|v| v.as_u64()).unwrap_or(0),
            },
            "threat_label": threat_label,
            "threat_categories": categories,
        }));
    }

    if vt_response.pointer("/error/code").and_then(|v| v.as_str()) == Some("NotFoundError") {
        return Some(json!({ "hash": hash, "not_found": true }));
    }

    None
}

#[async_trait::async_trait]
impl NodeExecutor for SoarCacheNode {
    async fn process(&self, msg: FlowMessage) -> Z8Result<Vec<FlowMessage>> {
        let fleet = resolve_fleet_url(&self.fleet_url);
        let token = env_non_empty("FLEET_COMMAND_TOKEN");
        let mut out_payload = msg.payload.clone();

        match self.operation.as_str() {
            "vt_lookup" => {
                let hash = msg
                    .payload
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();

                let mut hit = false;
                if let Some(obj) = out_payload.as_object_mut() {
                    obj.insert("cache_hit".into(), Value::Bool(false));
                    obj.insert("cached_stats".into(), Value::Null);
                    obj.insert("cached_threat_label".into(), Value::String(String::new()));
                    obj.insert("cached_threat_categories".into(), json!([]));
                    obj.insert("cache_age_secs".into(), Value::Null);
                }

                if is_valid_hash(hash) {
                    if let Ok((200..=299, resp)) = http_json(
                        Method::POST,
                        &format!("{fleet}/api/vt-cache/lookup"),
                        token.as_deref(),
                        &[],
                        Some(&json!({ "hash": hash })),
                        8000,
                    )
                    .await
                    {
                        if resp.get("hit").and_then(|v| v.as_bool()) == Some(true) {
                            hit = true;
                            if let Some(obj) = out_payload.as_object_mut() {
                                obj.insert("cache_hit".into(), Value::Bool(true));
                                let stats = resp.get("stats").cloned().unwrap_or_else(|| {
                                    json!({
                                        "malicious": resp.get("mal").and_then(|v| v.as_u64()).unwrap_or(0),
                                        "suspicious": resp.get("susp").and_then(|v| v.as_u64()).unwrap_or(0),
                                        "undetected": resp.get("undet").and_then(|v| v.as_u64()).unwrap_or(0),
                                    })
                                });
                                obj.insert("cached_stats".into(), stats);
                                obj.insert(
                                    "cached_threat_label".into(),
                                    Value::String(
                                        resp.get("threat_label")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .to_string(),
                                    ),
                                );
                                obj.insert(
                                    "cached_threat_categories".into(),
                                    resp.get("threat_categories").cloned().unwrap_or(json!([])),
                                );
                                obj.insert(
                                    "cache_age_secs".into(),
                                    resp.get("age_secs").cloned().unwrap_or(Value::Null),
                                );
                            }
                        }
                    }
                }

                let port = if hit { "hit" } else { "miss" };
                Ok(vec![msg.derive(msg.source_node, port, out_payload)])
            }
            "vt_store" => {
                let hash = msg
                    .payload
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let vt_body = msg.payload.get("vt").unwrap_or(&msg.payload);
                let mut stored = "skipped";
                if let Some(payload) = build_vt_store_payload(hash, vt_body) {
                    if let Ok((200..=299, _)) = http_json(
                        Method::POST,
                        &format!("{fleet}/api/vt-cache/store"),
                        token.as_deref(),
                        &[],
                        Some(&payload),
                        8000,
                    )
                    .await
                    {
                        stored = "stored";
                    } else {
                        stored = "failed";
                    }
                }
                if let Some(obj) = out_payload.as_object_mut() {
                    obj.insert("vt_cache_store".into(), Value::String(stored.to_string()));
                }
                Ok(vec![msg.derive(msg.source_node, "output", out_payload)])
            }
            "url_dedup" => {
                let url = msg
                    .payload
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                let agent_id = msg
                    .payload
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("000");
                let mut dup = false;
                if !url.is_empty() {
                    let key = format!("phish|{}|{}", agent_id, url.to_lowercase());
                    if let Ok((200..=299, resp)) = http_json(
                        Method::POST,
                        &format!("{fleet}/api/seen"),
                        token.as_deref(),
                        &[],
                        Some(&json!({ "key": key, "window_secs": self.window_secs })),
                        8000,
                    )
                    .await
                    {
                        dup = resp.get("duplicate").and_then(|v| v.as_bool()) == Some(true);
                    }
                }
                if let Some(obj) = out_payload.as_object_mut() {
                    obj.insert("_cacheHit".into(), Value::Bool(dup));
                    obj.insert("_cachedStats".into(), Value::Null);
                }
                let port = if dup { "hit" } else { "miss" };
                Ok(vec![msg.derive(msg.source_node, port, out_payload)])
            }
            _ => Ok(vec![msg.derive(msg.source_node, "miss", out_payload)]),
        }
    }

    async fn configure(&mut self, config: Value) -> Z8Result<()> {
        configure_fields!(config, self,
            "name" => name: str,
            "operation" => operation: str_lower,
            "windowSecs" => window_secs: u64,
            "fleetUrl" => fleet_url: str,
        );
        Ok(())
    }

    async fn validate(&self) -> Z8Result<()> {
        require_one_of(
            &self.operation,
            &["vt_lookup", "vt_store", "url_dedup"],
            "Invalid soar-intel-cache operation",
        )
    }

    fn node_type(&self) -> &str {
        "soar-intel-cache"
    }
}

node_factory!(SoarCacheNodeFactory, SoarCacheNode, "soar-intel-cache", {
    name: "SOAR Intel Cache".to_string(),
    operation: "vt_lookup".to_string(),
    window_secs: 600,
    fleet_url: String::new()
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_hashes_and_builds_vt_store_payload() {
        assert!(is_valid_hash(&"a".repeat(64)));
        assert!(is_valid_hash(&"b".repeat(32)));
        assert!(!is_valid_hash("not-a-hash"));

        let payload = build_vt_store_payload(
            &"a".repeat(64),
            &json!({
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 12, "suspicious": 1, "undetected": 50},
                        "popular_threat_classification": {
                            "suggested_threat_label": "trojan.eicar/test",
                            "popular_threat_category": [{"value": "trojan"}]
                        }
                    }
                }
            }),
        )
        .unwrap();
        assert_eq!(payload["stats"]["malicious"], 12);
        assert_eq!(payload["threat_label"], "trojan.eicar/test");
        assert_eq!(payload["threat_categories"][0], "trojan");

        let nf = build_vt_store_payload(
            &"a".repeat(64),
            &json!({"error": {"code": "NotFoundError"}}),
        )
        .unwrap();
        assert_eq!(nf["not_found"], true);
    }
}
