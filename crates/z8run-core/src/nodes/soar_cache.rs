//! SOAR Threat Intel Cache node (`soar-intel-cache`).
//!
//! Replaces n8n's `$getWorkflowStaticData('global')` with explicit cache lookup/store
//! calls to `fleet-monitor` (`/api/vt-cache/lookup`, `/api/vt-cache/store`, `/api/seen`).

use std::time::Duration;

use reqwest::Method;
use serde_json::{json, Value};

use super::soar_common::{
    env_non_empty, http_json, normalize_url_key, resolve_fleet_url, resolve_misp_url,
    resolve_trusted_token,
};
use super::soar_fleet::extract_valid_domain;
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
    misp_url: String,
    urlscan_wait_ms: u64,
    dry_run: bool,
}

fn gsb_label(threat_type: &str) -> &str {
    match threat_type {
        "SOCIAL_ENGINEERING" => "Phishing",
        "MALWARE" => "Malware",
        "UNWANTED_SOFTWARE" => "Unwanted software",
        "POTENTIALLY_HARMFUL_APPLICATION" => "Aplikasi berbahaya",
        other => other,
    }
}

struct RuntimeTiConfig {
    vt_enabled: bool,
    vt_key: Option<String>,
    mb_enabled: bool,
    mb_key: Option<String>,
    otx_enabled: bool,
    otx_key: Option<String>,
    misp_enabled: bool,
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    val.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

async fn load_runtime_ti_config(fleet: &str, token: Option<&str>) -> RuntimeTiConfig {
    let mut cfg = RuntimeTiConfig {
        vt_enabled: true,
        vt_key: None,
        mb_enabled: true,
        mb_key: None,
        otx_enabled: true,
        otx_key: None,
        misp_enabled: true,
    };
    if let Some(tok) = token {
        if let Ok((200..=299, body)) = http_json(
            Method::GET,
            &format!("{fleet}/api/settings/runtime-config"),
            Some(tok),
            &[],
            None,
            2500,
        )
        .await
        {
            if let Some(sources) = body.pointer("/threat_intel/sources") {
                if let Some(b) = sources.pointer("/virustotal/enabled").and_then(|v| v.as_bool()) {
                    cfg.vt_enabled = b;
                }
                if let Some(k) = non_empty_str(sources.pointer("/virustotal/api_key")) {
                    cfg.vt_key = Some(k);
                }
                if let Some(b) = sources.pointer("/malwarebazaar/enabled").and_then(|v| v.as_bool())
                {
                    cfg.mb_enabled = b;
                }
                if let Some(k) = non_empty_str(sources.pointer("/malwarebazaar/api_key")) {
                    cfg.mb_key = Some(k);
                }
                if let Some(b) = sources.pointer("/alienvault_otx/enabled").and_then(|v| v.as_bool())
                {
                    cfg.otx_enabled = b;
                }
                if let Some(k) = non_empty_str(sources.pointer("/alienvault_otx/api_key")) {
                    cfg.otx_key = Some(k);
                }
                if let Some(b) = sources.pointer("/misp/enabled").and_then(|v| v.as_bool()) {
                    cfg.misp_enabled = b;
                }
            }
        }
    }
    if cfg.vt_key.is_none() {
        cfg.vt_key = env_non_empty("VIRUSTOTAL_API_KEY").or_else(|| env_non_empty("VT_API_KEY"));
    }
    if cfg.mb_key.is_none() {
        cfg.mb_key = env_non_empty("MALWAREBAZAAR_API_KEY");
    }
    if cfg.otx_key.is_none() {
        cfg.otx_key = env_non_empty("OTX_API_KEY");
    }
    cfg
}

async fn fetch_virustotal(hash: &str, enabled: bool, api_key: Option<&str>) -> Value {
    if !enabled {
        return Value::Null;
    }
    let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) else {
        return json!({ "error": { "code": "MissingApiKey" } });
    };
    match http_json(
        Method::GET,
        &format!("https://www.virustotal.com/api/v3/files/{hash}"),
        None,
        &[("x-apikey", key)],
        None,
        10000,
    )
    .await
    {
        Ok((200..=299, val)) | Ok((404, val)) => val,
        Ok((_, val)) if val.get("error").is_some() => val,
        Ok((st, _)) => json!({ "error": { "code": format!("Http{st}") } }),
        Err(_) => json!({ "error": { "code": "RequestError" } }),
    }
}

async fn fetch_malwarebazaar(hash: &str, enabled: bool, api_key: Option<&str>) -> Value {
    if !enabled {
        return Value::Null;
    }
    let client = crate::egress::client();
    let Ok(mut req) = client.post("https://mb-api.abuse.ch/api/v1/") else {
        return Value::Null;
    };
    req = req
        .timeout(Duration::from_millis(8000))
        .header("Accept", "application/json")
        .form(&[("query", "get_info"), ("hash", hash)]);
    if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
        req = req.header("Auth-Key", key);
    }
    let Ok(resp) = req.send().await else {
        return Value::Null;
    };
    if !resp.status().is_success() {
        return Value::Null;
    }
    let Ok(text) = client.read_text(resp).await else {
        return Value::Null;
    };
    serde_json::from_str::<Value>(&text).unwrap_or(Value::Null)
}

async fn fetch_otx(hash: &str, enabled: bool, api_key: Option<&str>) -> Value {
    if !enabled {
        return Value::Null;
    }
    let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) else {
        return Value::Null;
    };
    match http_json(
        Method::GET,
        &format!("https://otx.alienvault.com/api/v1/indicators/file/{hash}/general"),
        None,
        &[("X-OTX-API-KEY", key)],
        None,
        8000,
    )
    .await
    {
        Ok((200..=299, val)) => val,
        _ => Value::Null,
    }
}

async fn fetch_misp(misp_url: &str, hash: &str, enabled: bool) -> Value {
    if !enabled {
        return Value::Null;
    }
    let tok = resolve_trusted_token(
        misp_url,
        &resolve_misp_url(""),
        &["MISP_INDEX_TOKEN", "MISP_API_TOKEN"],
    );
    let extra: Vec<(&str, &str)> = match tok.as_deref() {
        Some(t) => vec![("X-MISP-Token", t)],
        None => Vec::new(),
    };
    match http_json(
        Method::GET,
        &format!("{misp_url}/lookup?hash={hash}"),
        tok.as_deref(),
        &extra,
        None,
        5000,
    )
    .await
    {
        Ok((200..=299, val)) => val,
        _ => Value::Null,
    }
}

async fn fetch_gsb_url(url: &str) -> Value {
    let Some(key) =
        env_non_empty("GOOGLE_SAFE_BROWSING_API_KEY").or_else(|| env_non_empty("GSB_API_KEY"))
    else {
        return Value::Null;
    };
    let req_body = json!({
        "client": { "clientId": "soar-flow", "clientVersion": "1.0" },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{ "url": url }],
        }
    });
    match http_json(
        Method::POST,
        &format!("https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"),
        None,
        &[],
        Some(&req_body),
        10000,
    )
    .await
    {
        Ok((status, body)) => json!({ "statusCode": status, "body": body }),
        Err(_) => Value::Null,
    }
}

async fn fetch_urlscan_url(url: &str, wait_ms: u64) -> Value {
    let Some(key) = env_non_empty("URLSCAN_API_KEY") else {
        return Value::Null;
    };
    let submit_body = json!({ "url": url, "visibility": "unlisted" });
    let Ok((200..=299, submit_resp)) = http_json(
        Method::POST,
        "https://urlscan.io/api/v1/scan/",
        None,
        &[("API-Key", &key)],
        Some(&submit_body),
        10000,
    )
    .await
    else {
        return Value::Null;
    };
    let Some(uuid) = submit_resp
        .get("uuid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return Value::Null;
    };
    if wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }
    match http_json(
        Method::GET,
        &format!("https://urlscan.io/api/v1/result/{uuid}/"),
        None,
        &[("API-Key", &key)],
        None,
        10000,
    )
    .await
    {
        Ok((status, body)) => json!({ "statusCode": status, "body": body }),
        Err(_) => Value::Null,
    }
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
        let token = resolve_trusted_token(
            &fleet,
            &resolve_fleet_url(""),
            &["FLEET_COMMAND_TOKEN"],
        );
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
                if self.dry_run {
                    stored = "dry_run";
                } else if let Some(payload) = build_vt_store_payload(hash, vt_body) {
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
                if !self.dry_run && !url.is_empty() {
                    let key = format!("phish-cache|{}|{}", agent_id, normalize_url_key(url));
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
            "enrich_malware" => {
                let hash = msg
                    .payload
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if self.dry_run || !is_valid_hash(hash) {
                    if let Some(obj) = out_payload.as_object_mut() {
                        obj.insert("enrichment_skipped".into(), json!(true));
                    }
                    return Ok(vec![msg.derive(msg.source_node, "output", out_payload)]);
                }
                let misp_base = resolve_misp_url(&self.misp_url);
                let ti_cfg = load_runtime_ti_config(&fleet, token.as_deref()).await;
                let (vt, mb, otx, misp) = tokio::join!(
                    fetch_virustotal(hash, ti_cfg.vt_enabled, ti_cfg.vt_key.as_deref()),
                    fetch_malwarebazaar(hash, ti_cfg.mb_enabled, ti_cfg.mb_key.as_deref()),
                    fetch_otx(hash, ti_cfg.otx_enabled, ti_cfg.otx_key.as_deref()),
                    fetch_misp(&misp_base, hash, ti_cfg.misp_enabled),
                );
                if let Some(obj) = out_payload.as_object_mut() {
                    obj.insert("vt".into(), vt);
                    obj.insert("mb".into(), mb);
                    obj.insert("otx".into(), otx);
                    obj.insert("misp".into(), misp);
                }
                Ok(vec![msg.derive(msg.source_node, "output", out_payload)])
            }
            "enrich_phishing" => {
                let url = msg
                    .payload
                    .get("url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if self.dry_run || url.is_empty() {
                    if let Some(obj) = out_payload.as_object_mut() {
                        obj.insert("enrichment_skipped".into(), json!(true));
                    }
                    return Ok(vec![msg.derive(msg.source_node, "output", out_payload)]);
                }
                let (gsb, urlscan) = tokio::join!(
                    fetch_gsb_url(url),
                    fetch_urlscan_url(url, self.urlscan_wait_ms),
                );
                if let Some(obj) = out_payload.as_object_mut() {
                    obj.insert("gsb".into(), gsb);
                    obj.insert("urlscan".into(), urlscan);
                }
                Ok(vec![msg.derive(msg.source_node, "output", out_payload)])
            }
            "proactive_scan" => {
                let items = msg
                    .payload
                    .get("items")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if items.is_empty() {
                    return Ok(vec![msg.derive(
                        msg.source_node,
                        "empty",
                        json!({
                            "checked": 0,
                            "total_checked": 0,
                            "blocked": [],
                            "review": []
                        }),
                    )]);
                }

                let mut active_agent_ids: Vec<String> = Vec::new();
                if !self.dry_run {
                    if let Ok((200..=299, fl)) = http_json(
                        Method::GET,
                        &format!("{fleet}/api/fleet"),
                        token.as_deref(),
                        &[],
                        None,
                        8000,
                    )
                    .await
                    {
                        if let Some(agents) = fl.get("agents").and_then(|v| v.as_array()) {
                            for a in agents {
                                let status = a
                                    .get("status")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_ascii_lowercase();
                                if status != "active" {
                                    continue;
                                }
                                let aid = match a.get("id") {
                                    Some(Value::String(s)) if !s.trim().is_empty() => {
                                        s.trim().to_string()
                                    }
                                    Some(Value::Number(n)) => n.to_string(),
                                    _ => continue,
                                };
                                active_agent_ids.push(aid);
                            }
                        }
                    }
                }

                let mut checked: usize = 0;
                let mut blocked: Vec<Value> = Vec::new();
                let mut review: Vec<Value> = Vec::new();
                let mut incomplete: usize = 0;
                let mut failed: Vec<Value> = Vec::new();

                for item in &items {
                    let url = item
                        .get("url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if url.is_empty() {
                        continue;
                    }
                    checked += 1;

                    let seen_key = format!("proaktif|{}", normalize_url_key(url));
                    if !self.dry_run {
                        if let Ok((200..=299, resp)) = http_json(
                            Method::POST,
                            &format!("{fleet}/api/seen"),
                            token.as_deref(),
                            &[],
                            Some(&json!({ "key": seen_key, "window_secs": 3600, "peek": true })),
                            5000,
                        )
                        .await
                        {
                            if resp.get("duplicate").and_then(|v| v.as_bool()) == Some(true) {
                                continue;
                            }
                        }
                    }

                    let gsb_outcome: Option<(bool, String)> = if self.dry_run {
                        if item.get("gsb_incomplete").and_then(|v| v.as_bool()) == Some(true) {
                            None
                        } else {
                            let th = item
                                .get("gsb_threat")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let tp = item
                                .get("gsb_type")
                                .and_then(|v| v.as_str())
                                .unwrap_or("MALWARE")
                                .to_string();
                            Some((th, tp))
                        }
                    } else {
                        let gsb = fetch_gsb_url(url).await;
                        let st = gsb.get("statusCode").and_then(|v| v.as_u64()).unwrap_or(0);
                        let gbody = gsb.get("body").unwrap_or(&Value::Null);
                        if !(200..300).contains(&st) || !gbody.is_object() {
                            None
                        } else if let Some(m) = gbody
                            .get("matches")
                            .and_then(|v| v.as_array())
                            .and_then(|a| a.first())
                        {
                            Some((
                                true,
                                m.get("threatType")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("THREAT")
                                    .to_string(),
                            ))
                        } else {
                            Some((false, String::new()))
                        }
                    };

                    let Some((gsb_threat, gsb_type)) = gsb_outcome else {
                        incomplete += 1;
                        continue;
                    };

                    if !gsb_threat {
                        if !self.dry_run {
                            let _ = http_json(
                                Method::POST,
                                &format!("{fleet}/api/seen"),
                                token.as_deref(),
                                &[],
                                Some(&json!({ "key": seen_key, "window_secs": 3600 })),
                                5000,
                            )
                            .await;
                        }
                        continue;
                    }

                    let threat_label = gsb_label(&gsb_type).to_string();
                    match extract_valid_domain(url) {
                        Err(reason) => {
                            review.push(json!({
                                "url": url,
                                "type": threat_label,
                                "reason": reason,
                            }));
                        }
                        Ok(domain) => {
                            let mut ok_count: usize = 0;
                            if !self.dry_run {
                                for aid in &active_agent_ids {
                                    let cmd = json!({
                                        "agent_id": aid,
                                        "action": "sinkhole",
                                        "target": domain,
                                        "by": "proaktif-phishing",
                                    });
                                    if let Ok((200..=299, _)) = http_json(
                                        Method::POST,
                                        &format!("{fleet}/api/commands"),
                                        token.as_deref(),
                                        &[],
                                        Some(&cmd),
                                        8000,
                                    )
                                    .await
                                    {
                                        ok_count += 1;
                                    }
                                }
                                if ok_count == 0 {
                                    failed.push(json!({
                                        "url": url,
                                        "domain": domain,
                                        "type": threat_label,
                                        "reason": if active_agent_ids.is_empty() {
                                            "no active agents"
                                        } else {
                                            "command dispatch failed"
                                        },
                                    }));
                                    continue;
                                }
                                let _ = http_json(
                                    Method::POST,
                                    &format!("{fleet}/api/seen"),
                                    token.as_deref(),
                                    &[],
                                    Some(&json!({ "key": seen_key, "window_secs": 3600 })),
                                    5000,
                                )
                                .await;
                            }
                            blocked.push(json!({
                                "url": url,
                                "domain": domain,
                                "type": threat_label,
                                "agents": ok_count,
                                "simulated": self.dry_run,
                            }));
                        }
                    }
                }

                if blocked.is_empty() && review.is_empty() && failed.is_empty() && incomplete == 0 {
                    return Ok(vec![msg.derive(
                        msg.source_node,
                        "empty",
                        json!({
                            "checked": checked,
                            "total_checked": checked,
                            "blocked": [],
                            "review": [],
                            "failed": failed,
                            "incomplete": incomplete
                        }),
                    )]);
                }

                let mut parts = String::from("PROAKTIF: ");
                if !blocked.is_empty() {
                    parts.push_str(&format!("DIBLOKIR {} | ", blocked.len()));
                }
                if !review.is_empty() {
                    parts.push_str(&format!("REVIEW {} | ", review.len()));
                }
                if !failed.is_empty() {
                    parts.push_str(&format!("GAGAL {} | ", failed.len()));
                }
                if incomplete > 0 {
                    parts.push_str(&format!("UNVERIFIED {} | ", incomplete));
                }
                parts.push_str(&format!("Total dicek {checked}"));

                Ok(vec![msg.derive(
                    msg.source_node,
                    "output",
                    json!({
                        "checked": checked,
                        "total_checked": checked,
                        "blocked": blocked,
                        "review": review,
                        "failed": failed,
                        "incomplete": incomplete,
                        "message": parts,
                    }),
                )])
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
            "mispUrl" => misp_url: str,
            "urlscanWaitMs" => urlscan_wait_ms: u64,
            "dryRun" => dry_run: bool,
        );
        Ok(())
    }

    async fn validate(&self) -> Z8Result<()> {
        require_one_of(
            &self.operation,
            &[
                "vt_lookup",
                "vt_store",
                "url_dedup",
                "enrich_malware",
                "enrich_phishing",
                "proactive_scan",
            ],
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
    fleet_url: String::new(),
    misp_url: String::new(),
    urlscan_wait_ms: 35000,
    dry_run: false
});

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn make_node(operation: &str, dry_run: bool) -> SoarCacheNode {
        SoarCacheNode {
            name: "test-cache".into(),
            operation: operation.into(),
            window_secs: 600,
            fleet_url: String::new(),
            misp_url: String::new(),
            urlscan_wait_ms: 0,
            dry_run,
        }
    }

    #[tokio::test]
    async fn enrich_dry_run_preserves_payload_fields() {
        let m_node = make_node("enrich_malware", true);
        let msg = FlowMessage::new(
            Uuid::now_v7(),
            "miss",
            json!({ "filename": "drop.exe", "hash": "a".repeat(64), "agent_id": "001" }),
            Uuid::now_v7(),
        );
        let out = m_node.process(msg).await.unwrap();
        assert_eq!(out[0].source_port, "output");
        assert_eq!(out[0].payload["filename"], "drop.exe");
        assert_eq!(out[0].payload["enrichment_skipped"], true);

        let p_node = make_node("enrich_phishing", true);
        let pmsg = FlowMessage::new(
            Uuid::now_v7(),
            "miss",
            json!({ "url": "https://evil.invalid/login", "agent_id": "002" }),
            Uuid::now_v7(),
        );
        let pout = p_node.process(pmsg).await.unwrap();
        assert_eq!(pout[0].source_port, "output");
        assert_eq!(pout[0].payload["url"], "https://evil.invalid/login");
        assert_eq!(pout[0].payload["enrichment_skipped"], true);
    }

    #[tokio::test]
    async fn proactive_scan_handles_empty_and_classifies_blocked_vs_review() {
        let node = make_node("proactive_scan", true);
        let empty_msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({ "items": [], "count": 0 }),
            Uuid::now_v7(),
        );
        let empty_out = node.process(empty_msg).await.unwrap();
        assert_eq!(empty_out[0].source_port, "empty");

        let mixed_msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({
                "items": [
                    { "url": "https://malware.invalid/drop.exe", "gsb_threat": true, "gsb_type": "MALWARE" },
                    { "url": "http://198.51.100.4/bin", "gsb_threat": true, "gsb_type": "SOCIAL_ENGINEERING" },
                    { "url": "https://clean.invalid/ok", "gsb_threat": false }
                ]
            }),
            Uuid::now_v7(),
        );
        let out = node.process(mixed_msg).await.unwrap();
        assert_eq!(out[0].source_port, "output");
        assert_eq!(out[0].payload["checked"], 3);
        assert_eq!(out[0].payload["blocked"][0]["domain"], "malware.invalid");
        assert_eq!(out[0].payload["review"][0]["reason"], "target bukan domain valid");
        assert!(out[0].payload["message"]
            .as_str()
            .unwrap()
            .contains("PROAKTIF: DIBLOKIR 1 | REVIEW 1 | Total dicek 3"));
    }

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

    #[tokio::test]
    async fn proactive_scan_emits_output_when_incomplete_even_if_blocked_empty() {
        let node = make_node("proactive_scan", true);
        let msg = FlowMessage::new(
            Uuid::now_v7(),
            "output",
            json!({
                "items": [
                    { "url": "https://unverified.invalid/x", "gsb_incomplete": true }
                ]
            }),
            Uuid::now_v7(),
        );
        let out = node.process(msg).await.unwrap();
        assert_eq!(out[0].source_port, "output");
        assert_eq!(out[0].payload["incomplete"], 1);
        assert!(out[0].payload["message"]
            .as_str()
            .unwrap()
            .contains("UNVERIFIED 1"));
    }

    #[tokio::test]
    async fn fetch_virustotal_reports_missing_api_key_when_enabled_and_null_when_disabled() {
        let missing = fetch_virustotal(&"a".repeat(64), true, None).await;
        assert_eq!(missing["error"]["code"], "MissingApiKey");

        let disabled = fetch_virustotal(&"a".repeat(64), false, None).await;
        assert!(disabled.is_null());
    }
}
