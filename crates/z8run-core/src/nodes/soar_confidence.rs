//! SOAR Confidence Matrix & Autonomy Policy node (`soar-confidence-matrix`).
//!
//! Consolidates VirusTotal, MalwareBazaar, AlienVault OTX, MISP, Google Safe
//! Browsing, URLScan.io, system-file guards, and process-chain rules into
//! deterministic severity, confidence, and HITL/auto autonomy decisions.

use std::sync::LazyLock;

use regex::Regex;
use reqwest::Method;
use serde_json::{json, Value};

use super::soar_common::{
    http_json, normalize_url_key, resolve_fleet_url, resolve_trusted_token,
};
use crate::configure_fields;
use crate::engine::NodeExecutor;
use crate::error::Z8Result;
use crate::message::FlowMessage;
use crate::node_factory;
use crate::utils::node_helpers::require_one_of;

static MALWARE_FAMILY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(trojan|ransom|backdoor|stealer|infostealer|rat|worm|banker|dropper|loader|rootkit|spyware|keylogger|botnet|exploit|coinminer)").unwrap()
});

const EICAR_SHA256: &str = "275a021bbfb6489e5a62c837bd1997d1c35b5bd83db497d624139cf10d4cc1399";
const EICAR_MD5: &str = "44d88612fea8a8f36de82e1278abb02f";

const RISKY_EXT: &[&str] = &[
    "exe", "dll", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "jar",
    "msi", "msp", "apk", "sh", "bash", "bin", "run", "elf", "deb", "rpm", "py", "pyc", "pl", "php",
    "wsf", "wsh", "lnk", "iso", "img", "dmg", "app", "desktop", "hta", "cpl", "sys", "drv", "ocx",
    "reg", "pif", "msc", "job", "scf", "inf", "ins", "asp", "aspx", "jsp", "vba",
];

const BENIGN_EXT: &[&str] = &[
    "mp4", "mkv", "avi", "mov", "webm", "flv", "wmv", "m4v", "mpg", "mpeg", "3gp", "mp3", "wav",
    "flac", "aac", "ogg", "m4a", "opus", "wma", "mid", "midi", "jpg", "jpeg", "png", "gif", "bmp",
    "webp", "heic", "heif", "svg", "ico", "tif", "tiff", "raw", "cr2", "nef", "psd", "pdf", "txt",
    "md", "markdown", "csv", "tsv", "rtf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt",
    "ods", "odp", "epub", "mobi", "html", "htm", "json", "xml", "yaml", "yml", "toml", "ini",
    "conf", "properties", "ttf", "otf", "woff", "woff2", "eot", "srt", "vtt", "ass", "sub",
];

const MALICIOUS_MB_TAGS: &[&str] = &[
    "ransomware",
    "trojan",
    "backdoor",
    "banker",
    "infostealer",
    "rat",
    "keylogger",
    "botnet",
    "apt",
    "dropper",
    "loader",
];

pub struct SoarConfidenceNode {
    name: String,
    mode: String,
    vt_high_threshold: u64,
    vt_critical_threshold: u64,
    mb_auto_escalate: bool,
    otx_min_pulses: u64,
    use_fleet_config: bool,
    fleet_url: String,
}

#[derive(Debug, Clone)]
pub struct TiThresholds {
    pub vt_high: u64,
    pub vt_critical: u64,
    pub mb_auto_escalate: bool,
    pub otx_min_pulses: u64,
}

fn phish_hash_hex(s: &str) -> String {
    let mut h1: u32 = 0x811c_9dc5;
    let mut h2: u32 = 0x9e37_79b9;
    for (idx, ch) in s.encode_utf16().enumerate() {
        h1 = (h1 ^ (ch as u32)).wrapping_mul(0x0100_0193);
        h2 = (h2 ^ ((ch as u32).wrapping_add(idx as u32))).wrapping_mul(0x85eb_ca6b);
    }
    format!("{:08x}{:08x}", h1, h2)
}

fn extract_domain_and_ip_flag(raw_url: &str) -> (String, bool) {
    let raw = raw_url.trim();
    let domain = if let Ok(parsed) = url::Url::parse(raw) {
        parsed.host_str().unwrap_or("").to_string()
    } else {
        raw.split("://")
            .nth(1)
            .unwrap_or(raw)
            .split(['/', '?', '#', ':'])
            .next()
            .unwrap_or("")
            .to_string()
    };
    let domain = domain.to_ascii_lowercase().trim().to_string();
    let is_ip = domain.parse::<std::net::IpAddr>().is_ok() || domain.contains(':');
    (domain, is_ip)
}

pub fn evaluate_chain(input: &Value) -> Value {
    let rule_level = input
        .get("rule_level")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let rule_id = input
        .get("rule_id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let agent_id = input
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("000");

    let (severity, severity_icon, severity_label, silent) = if rule_level >= 12 {
        ("CRITICAL", "ALERT", "KRITIS", false)
    } else if rule_level >= 7 {
        ("HIGH", "HIGH", "TINGGI", false)
    } else {
        ("MEDIUM", "WARN", "SEDANG", true)
    };

    let tier = if severity == "CRITICAL" {
        "hitl-chain-critical"
    } else {
        "hitl-chain"
    };
    let decision_key = format!("chain:{rule_id}:{agent_id}");
    let did: String = decision_key.chars().take(16).collect();
    let chain_obj = input.get("chain").cloned().unwrap_or(Value::Null);
    let filepath = input
        .get("filepath")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| chain_obj.get("image").and_then(|v| v.as_str()))
        .or_else(|| chain_obj.get("parentImage").and_then(|v| v.as_str()))
        .unwrap_or("");

    json!({
        "filename": input.get("filename").cloned().unwrap_or(json!("unknown")),
        "filepath": filepath,
        "hash": Value::Null,
        "agent_id": agent_id,
        "agent_name": input.get("agent_name").cloned().unwrap_or(json!("unknown")),
        "srcip": input.get("srcip").cloned().unwrap_or(json!("0.0.0.0")),
        "malicious": 0,
        "suspicious": 0,
        "undetected": 0,
        "total": 0,
        "detection_ratio": format!("chain rule {rule_id}"),
        "timestamp": input.get("timestamp").cloned().unwrap_or_else(|| json!(chrono::Utc::now().to_rfc3339())),
        "rule_id": rule_id,
        "rule_level": rule_level,
        "rule_description": input.get("rule_description").cloned().unwrap_or(json!("Process chain mencurigakan")),
        "severity": severity,
        "severityIcon": severity_icon,
        "severityLabel": severity_label,
        "silent": silent,
        "should_active_response": false,
        "source": "chain",
        "chain": chain_obj,
        "policy_tier": tier,
        "confidence": "medium",
        "autonomy": "hitl",
        "needs_decision": true,
        "action_kind": "acknowledge",
        "hitl_deadline_secs": 900,
        "decision_key": decision_key,
        "did": did,
        "policy_reason": "rantai proses mencurigakan: binary bisa sah -> keputusan analis",
        "notify": true,
    })
}

pub fn evaluate_malware(input: &Value, th: &TiThresholds) -> Value {
    let cache_hit = input
        .get("cache_hit")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let vt_root = input.get("vt").unwrap_or(&Value::Null);
    let otx_root = input.get("otx").unwrap_or(&Value::Null);
    let mb_root = input.get("mb").unwrap_or(&Value::Null);
    let misp_root = input.get("misp").unwrap_or(&Value::Null);

    let is_otx = otx_root.get("pulse_info").is_some();
    let otx_pulses = if is_otx {
        otx_root
            .pointer("/pulse_info/count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
    } else {
        0
    };
    let otx_threat = is_otx && otx_pulses >= th.otx_min_pulses;

    let vt_has_attrs = vt_root.pointer("/data/attributes").is_some()
        || input.pointer("/data/attributes").is_some();

    let (stats, ptc, analysis_results) = if cache_hit {
        (
            input.get("cached_stats").cloned().unwrap_or(json!({})),
            json!({
                "suggested_threat_label": input.get("cached_threat_label").cloned().unwrap_or(json!("")),
                "popular_threat_category": input.get("cached_threat_categories").cloned().unwrap_or(json!([])),
            }),
            Value::Null,
        )
    } else if is_otx && !vt_has_attrs {
        (json!({}), json!({}), Value::Null)
    } else {
        let attrs = vt_root
            .pointer("/data/attributes")
            .or_else(|| input.pointer("/data/attributes"))
            .unwrap_or(&Value::Null);
        (
            attrs
                .get("last_analysis_stats")
                .cloned()
                .unwrap_or(json!({})),
            attrs
                .get("popular_threat_classification")
                .cloned()
                .unwrap_or(json!({})),
            attrs
                .get("last_analysis_results")
                .cloned()
                .unwrap_or(Value::Null),
        )
    };

    let mut vt_threat_label = ptc
        .get("suggested_threat_label")
        .and_then(|v| v.as_str())
        .or_else(|| input.get("cached_threat_label").and_then(|v| v.as_str()))
        .unwrap_or("")
        .trim()
        .to_string();

    let vt_threat_categories: Vec<String> = ptc
        .get("popular_threat_category")
        .and_then(|v| v.as_array())
        .or_else(|| {
            input
                .get("cached_threat_categories")
                .and_then(|v| v.as_array())
        })
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    c.get("value")
                        .and_then(|v| v.as_str())
                        .or_else(|| c.as_str())
                        .map(|s| s.trim().to_string())
                })
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut vt_family_engines: u64 = 0;
    let mut vt_sample_verdicts: Vec<String> = Vec::new();
    if let Some(map) = analysis_results.as_object() {
        for (eng, res) in map {
            if res.get("category").and_then(|v| v.as_str()) == Some("malicious") {
                let label = res
                    .get("result")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();
                if !label.is_empty() && MALWARE_FAMILY_RE.is_match(label) {
                    vt_family_engines += 1;
                    if vt_sample_verdicts.len() < 3 {
                        vt_sample_verdicts.push(format!("{eng}: {label}"));
                    }
                }
            }
        }
    }

    // MalwareBazaar
    let mut mb_known = false;
    let mut mb_malicious = false;
    let mut mb_signature = String::new();
    let mut mb_tags: Vec<String> = Vec::new();
    let mut mb_file_type = String::new();
    let mut mb_query_status = "not_checked".to_string();
    if let Some(qs) = mb_root.get("query_status").and_then(|v| v.as_str()) {
        mb_query_status = qs.to_string();
        if qs == "ok" {
            if let Some(data_val) = mb_root.get("data") {
                let d = data_val
                    .as_array()
                    .and_then(|a| a.first())
                    .unwrap_or(data_val);
                mb_known = true;
                mb_signature = d
                    .get("signature")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                mb_file_type = d
                    .get("file_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if let Some(arr) = d.get("tags").and_then(|v| v.as_array()) {
                    mb_tags = arr
                        .iter()
                        .filter_map(|t| t.as_str().map(String::from))
                        .collect();
                }
                mb_malicious = (!mb_signature.is_empty() && mb_signature != "n/a")
                    || mb_tags
                        .iter()
                        .any(|t| MALICIOUS_MB_TAGS.contains(&t.to_ascii_lowercase().as_str()));
            }
        }
    }
    let mb_threat = mb_known && mb_malicious;

    // MISP
    let misp_matches = misp_root
        .get("matches")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let misp_hit =
        misp_root.get("found").and_then(|v| v.as_bool()) == Some(true) && !misp_matches.is_empty();
    let misp_to_ids = misp_matches
        .iter()
        .any(|m| m.get("to_ids").and_then(|v| v.as_bool()) == Some(true));
    let misp_threat = misp_hit;
    let misp_event = misp_matches
        .first()
        .and_then(|m| m.get("event_info"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let misp_tags = misp_matches
        .first()
        .and_then(|m| m.get("tags"))
        .cloned()
        .unwrap_or(json!([]));

    let hash_str = input
        .get("hash")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_eicar = hash_str
        .map(|h| h.to_ascii_lowercase())
        .is_some_and(|h| h == EICAR_SHA256 || h == EICAR_MD5);

    let malicious = stats.get("malicious").and_then(|v| v.as_u64()).unwrap_or(0);
    let suspicious = stats.get("suspicious").and_then(|v| v.as_u64()).unwrap_or(0);
    let undetected = stats.get("undetected").and_then(|v| v.as_u64()).unwrap_or(0);
    let total = malicious + suspicious + undetected;
    if is_eicar && total == 0 && vt_threat_label.is_empty() {
        vt_threat_label = "eicar.test.file".to_string();
    }
    let detection_ratio = if total == 0 && is_eicar {
        "EICAR-Test-File (built-in)".to_string()
    } else if total == 0 && is_otx {
        format!("{otx_pulses} pulse OTX")
    } else {
        format!("{malicious}/{total}")
    };

    let vt_confirmed_malware = malicious >= 1
        && (MALWARE_FAMILY_RE.is_match(&vt_threat_label)
            || vt_threat_categories
                .iter()
                .any(|c| MALWARE_FAMILY_RE.is_match(c))
            || vt_family_engines >= 1);

    let filename = input
        .get("filename")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let filepath = input
        .get("filepath")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let agent_id = input
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("000");
    let rule_id = input
        .get("rule_id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let is_system_file = input
        .get("is_system_file")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_canary_tampered = input
        .get("is_canary_tampered")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_double_extension = input
        .get("is_double_extension")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_exec = input
        .get("is_exec")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let ext = filename
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let is_risky_ext = RISKY_EXT.contains(&ext.as_str());
    let is_benign_ext = BENIGN_EXT.contains(&ext.as_str());

    let vt_known = total > 0;
    let vt_err_code = vt_root
        .pointer("/error/code")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let vt_unverified =
        !cache_hit && !vt_known && !vt_err_code.is_empty() && vt_err_code != "NotFoundError";

    let has_indicator = malicious >= 1
        || suspicious >= 1
        || mb_threat
        || otx_threat
        || misp_threat
        || is_canary_tampered
        || is_double_extension
        || is_eicar;
    let unknown_exec_review =
        !is_system_file && !has_indicator && !vt_known && !vt_unverified && (is_risky_ext || is_exec);

    let (severity, severity_icon, severity_label, silent, decision) = if is_system_file {
        ("MEDIUM", "WARN", "SEDANG", false, "system-file")
    } else if is_canary_tampered {
        ("CRITICAL", "ALERT", "KRITIS", false, "ransomware-canary")
    } else if is_eicar
        || malicious >= th.vt_critical
        || (mb_threat && malicious >= 2)
        || (vt_confirmed_malware && malicious >= 5)
        || (is_double_extension && malicious >= 2)
    {
        ("CRITICAL", "CRITICAL", "KRITIS", false, "threat-critical")
    } else if is_double_extension
        || (mb_threat && th.mb_auto_escalate)
        || otx_threat
        || misp_threat
        || malicious >= th.vt_high
        || (vt_confirmed_malware && malicious >= 1)
    {
        ("HIGH", "HIGH", "TINGGI", false, "threat-high")
    } else if has_indicator {
        ("MEDIUM", "WARN", "SEDANG", true, "weak-indicator")
    } else if vt_unverified && (is_risky_ext || is_exec) {
        ("MEDIUM", "WARN", "SEDANG", true, "unverified")
    } else if unknown_exec_review {
        ("MEDIUM", "WARN", "SEDANG", true, "unknown-executable")
    } else {
        ("INFO", "INFO", "INFO", true, "no-indicator")
    };

    let notify = is_system_file
        || is_canary_tampered
        || is_double_extension
        || is_eicar
        || !(decision == "no-indicator" && is_benign_ext);

    let hash_key = match hash_str {
        Some(h) => h.to_ascii_lowercase(),
        None => {
            let fp = input.get("filepath").and_then(|v| v.as_str()).unwrap_or("");
            format!("nohash:{}", phish_hash_hex(&format!("{agent_id}|{rule_id}|{fp}")))
        }
    };

    let (tier, confidence, autonomy, needs_decision, action_kind, deadline_secs, reason) =
        if is_system_file {
            (
                "manual-config",
                "none",
                "notify-hold",
                false,
                "fp_only",
                0u64,
                "perubahan file konfigurasi sistem: bukan vonis malware, AR dimatikan",
            )
        } else if is_canary_tampered {
            (
                "auto-canary-critical",
                "high",
                "auto",
                false,
                "fp_only",
                0u64,
                "file umpan canary ransomware dimodifikasi (T1486) -> isolasi otomatis segera",
            )
        } else if severity == "CRITICAL" || severity == "HIGH" {
            let tier = if severity == "CRITICAL" {
                "auto-critical"
            } else {
                "auto-high"
            };
            let reason = if is_eicar
                && !(malicious >= 1 || mb_threat || misp_threat || otx_threat)
            {
                "Signature standar uji anti-malware EICAR terdeteksi; karantina otomatis dan notifikasi"
            } else if is_double_extension
                && !(malicious >= 1 || mb_threat || misp_threat || otx_threat)
            {
                "penyamaran ekstensi ganda (T1036.007) -> karantina otomatis + notifikasi"
            } else {
                "indikator threat intel / keluarga malware terkonfirmasi -> karantina otomatis + notifikasi"
            };
            (tier, "high", "auto", false, "fp_only", 0u64, reason)
        } else if severity == "MEDIUM" && (has_indicator || unknown_exec_review || vt_unverified) {
            let reason = if vt_unverified && vt_err_code == "MissingApiKey" {
                "API key VirusTotal belum dikonfigurasi (degraded); butuh keputusan analis"
            } else if vt_unverified {
                "VirusTotal tidak dapat diakses / rate-limited (degraded); butuh keputusan analis"
            } else {
                "indikator lemah / belum terverifikasi -> keputusan analis"
            };
            (
                "hitl-review",
                "medium",
                "hitl",
                true,
                "quarantine",
                900u64,
                reason,
            )
        } else {
            (
                "observe",
                "low",
                "observe",
                false,
                "fp_only",
                0u64,
                "tanpa indikator malware: dicatat untuk observasi",
            )
        };

    let should_active_response = autonomy == "auto" && !is_system_file;
    let source = if cache_hit {
        "vt-cache"
    } else if is_otx && !vt_known {
        "otx"
    } else {
        "vt"
    };
    let did: String = hash_key.chars().take(16).collect();

    let mut out = serde_json::Map::new();
    for (k, v) in [
        ("filename", json!(filename)),
        ("filepath", json!(filepath)),
        ("hash", input.get("hash").cloned().unwrap_or(Value::Null)),
        ("hash_available", input.get("hash_available").cloned().unwrap_or(json!(hash_str.is_some()))),
        ("agent_id", json!(agent_id)),
        ("agent_name", input.get("agent_name").cloned().unwrap_or(json!("unknown"))),
        ("srcip", input.get("srcip").cloned().unwrap_or(json!("0.0.0.0"))),
        ("rule_id", json!(rule_id)),
        ("rule_level", input.get("rule_level").cloned().unwrap_or(json!(0))),
        ("rule_description", input.get("rule_description").cloned().unwrap_or(json!("No description"))),
        ("timestamp", input.get("timestamp").cloned().unwrap_or_else(|| json!(chrono::Utc::now().to_rfc3339()))),
        ("is_system_file", json!(is_system_file)),
        ("is_exec", json!(is_exec)),
        ("is_canary_tampered", json!(is_canary_tampered)),
        ("is_double_extension", json!(is_double_extension)),
        ("malicious", json!(malicious)),
        ("suspicious", json!(suspicious)),
        ("undetected", json!(undetected)),
        ("total", json!(total)),
        ("detection_ratio", json!(detection_ratio)),
        ("severity", json!(severity)),
        ("severityIcon", json!(severity_icon)),
        ("severityLabel", json!(severity_label)),
        ("silent", json!(silent)),
        ("has_indicator", json!(has_indicator)),
        ("unknown_exec_review", json!(unknown_exec_review)),
        ("vt_unverified", json!(vt_unverified)),
        ("vt_confirmed_malware", json!(vt_confirmed_malware)),
        ("vt_threat_label", json!(vt_threat_label)),
        ("vt_threat_categories", json!(vt_threat_categories)),
        ("vt_family_engines", json!(vt_family_engines)),
        ("vt_sample_verdicts", json!(vt_sample_verdicts)),
        ("vt_high_threshold", json!(th.vt_high)),
        ("vt_critical_threshold", json!(th.vt_critical)),
        ("decision", json!(decision)),
        ("notify", json!(notify)),
        ("source", json!(source)),
        ("otx_threat", json!(otx_threat)),
        ("otx_pulses", json!(otx_pulses)),
        ("cache_hit", json!(cache_hit)),
        ("mb_known", json!(mb_known)),
        ("mb_malicious", json!(mb_malicious)),
        ("mb_signature", json!(mb_signature)),
        ("mb_tags", json!(mb_tags)),
        ("mb_file_type", json!(mb_file_type)),
        ("mb_query_status", json!(mb_query_status)),
        ("mb_threat", json!(mb_threat)),
        ("misp_hit", json!(misp_hit)),
        ("misp_to_ids", json!(misp_to_ids)),
        ("misp_threat", json!(misp_threat)),
        ("misp_event", json!(misp_event)),
        ("misp_tags", misp_tags),
        ("policy_tier", json!(tier)),
        ("confidence", json!(confidence)),
        ("autonomy", json!(autonomy)),
        ("needs_decision", json!(needs_decision)),
        ("action_kind", json!(action_kind)),
        ("hitl_deadline_secs", json!(deadline_secs)),
        ("decision_key", json!(hash_key)),
        ("did", json!(did)),
        ("policy_reason", json!(reason)),
        ("should_active_response", json!(should_active_response)),
        ("syscheck", input.get("syscheck").cloned().unwrap_or(Value::Null)),
    ] {
        out.insert(k.to_string(), v);
    }
    Value::Object(out)
}

pub fn evaluate_phishing(input: &Value) -> Value {
    let cache_hit = input
        .get("_cacheHit")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let (gsb_status, gsb_threat, gsb_type, us_ready, us_malicious, us_score) =
        if cache_hit && input.get("_cachedStats").is_some_and(|v| v.is_object()) {
            let c = &input["_cachedStats"];
            (
                c.get("gsb_status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unavailable")
                    .to_string(),
                c.get("gsb_threat").and_then(|v| v.as_bool()).unwrap_or(false),
                c.get("gsb_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                c.get("us_ready").and_then(|v| v.as_bool()).unwrap_or(false),
                c.get("us_malicious")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                c.get("us_score").and_then(|v| v.as_u64()).unwrap_or(0),
            )
        } else {
            let g = input.get("gsb").unwrap_or(&Value::Null);
            let gcode = g.get("statusCode").and_then(|v| v.as_u64());
            let gbody = g.get("body").unwrap_or(g);
            let (gs, gt, gtp) = if gbody.is_object()
                && (gcode == Some(200) || (gcode.is_none() && gbody.get("matches").is_some()))
            {
                if let Some(m) = gbody
                    .get("matches")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                {
                    (
                        "threat".to_string(),
                        true,
                        m.get("threatType")
                            .and_then(|v| v.as_str())
                            .unwrap_or("THREAT")
                            .to_string(),
                    )
                } else {
                    ("clean".to_string(), false, String::new())
                }
            } else {
                ("unavailable".to_string(), false, String::new())
            };

            let u = input.get("urlscan").unwrap_or(&Value::Null);
            let ucode = u.get("statusCode").and_then(|v| v.as_u64());
            let ubody = u.get("body").unwrap_or(u);
            let ov = ubody.pointer("/verdicts/overall").filter(|v| v.is_object());
            let (ur, um, us) = if (ucode == Some(200) || ucode.is_none()) && ov.is_some() {
                let ov = ov.unwrap();
                (
                    true,
                    ov.get("malicious")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    ov.get("score").and_then(|v| v.as_u64()).unwrap_or(0),
                )
            } else {
                (false, false, 0)
            };

            (gs, gt, gtp, ur, um, us)
        };

    let sources_ok = gsb_status != "unavailable" || us_ready;
    let verdict = if !sources_ok {
        "unverified"
    } else if gsb_threat || us_malicious {
        "malicious"
    } else if us_ready && us_score >= 40 {
        "suspicious"
    } else if gsb_status == "clean" || (us_ready && !us_malicious) {
        "aman"
    } else {
        "unverified"
    };

    let raw_url = input
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let agent_id = input
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("000");
    let (domain, is_ip_literal) = extract_domain_and_ip_flag(raw_url);
    let norm_url = normalize_url_key(raw_url);
    let decision_key = format!("phish:{}", phish_hash_hex(&format!("{agent_id}|{norm_url}")));

    let is_threat = verdict != "aman";
    let auto_block = verdict == "malicious" && !is_ip_literal;
    let need_confirm =
        verdict == "suspicious" || verdict == "unverified" || (verdict == "malicious" && is_ip_literal);
    let needs_decision = need_confirm;
    let status_fleet = if auto_block {
        "blocked"
    } else {
        "detected"
    };

    let (severity, severity_icon, severity_label) = match verdict {
        "malicious" => ("HIGH", "HIGH", "BERBAHAYA"),
        "suspicious" => ("MEDIUM", "WARN", "MENCURIGAKAN"),
        "unverified" => ("UNVERIFIED", "UNVERIFIED", "PERLU VERIFIKASI"),
        _ => ("SAFE", "SAFE", "AMAN"),
    };

    let gsb_label = match gsb_type.as_str() {
        "SOCIAL_ENGINEERING" => "Phishing".to_string(),
        "MALWARE" => "Malware".to_string(),
        "UNWANTED_SOFTWARE" => "Unwanted software".to_string(),
        "POTENTIALLY_HARMFUL_APPLICATION" => "Aplikasi berbahaya".to_string(),
        other => other.replace('_', " "),
    };
    let gsb_text = match gsb_status.as_str() {
        "threat" => format!("TERDAFTAR - {gsb_label}"),
        "clean" => "bersih".to_string(),
        _ => "tidak tersedia".to_string(),
    };
    let us_text = if us_ready {
        format!(
            "skor {}{}",
            us_score,
            if us_malicious { " (malicious)" } else { "" }
        )
    } else {
        "belum siap".to_string()
    };

    let decision_reason = if verdict == "malicious" && is_ip_literal {
        "Indikator berbahaya menggunakan IP literal (tidak dapat di-sinkhole) -> keputusan analis".to_string()
    } else if gsb_threat {
        "Google Safe Browsing menandai URL sebagai ancaman -> auto-block (sinkhole domain)"
            .to_string()
    } else if us_malicious {
        "URLScan.io verdict malicious -> auto-block (sinkhole domain)".to_string()
    } else if verdict == "unverified" {
        "Sumber reputasi gagal/unverified -> tidak dianggap aman, keputusan analis".to_string()
    } else if need_confirm {
        format!("URLScan skor {us_score} (mencurigakan) -> keputusan analis (tombol)")
    } else {
        "URL dinilai aman oleh GSB/URLScan".to_string()
    };

    let degraded = verdict == "unverified";
    let degraded_reason = if degraded {
        "Deteksi TERDEGRADASI: sumber reputasi (GSB/URLScan) tidak dapat memverifikasi, keyakinan berkurang"
    } else {
        ""
    };

    json!({
        "url": raw_url,
        "domain": domain,
        "is_ip_literal": is_ip_literal,
        "srcip": input.get("srcip").cloned().unwrap_or(json!("")),
        "source_file": input.get("source_file").cloned().unwrap_or(json!("")),
        "agent_id": agent_id,
        "agent_name": input.get("agent_name").cloned().unwrap_or(json!("")),
        "rule_id": input.get("rule_id").cloned().unwrap_or(json!("100002")),
        "rule_level": input.get("rule_level").cloned().unwrap_or(json!(10)),
        "timestamp": input.get("timestamp").cloned().unwrap_or_else(|| json!(chrono::Utc::now().to_rfc3339())),
        "gsb_status": gsb_status,
        "gsb_threat": gsb_threat,
        "gsb_type": gsb_type,
        "us_ready": us_ready,
        "us_malicious": us_malicious,
        "us_score": us_score,
        "gsb_text": gsb_text,
        "us_text": us_text,
        "verdict": verdict,
        "is_threat": is_threat,
        "auto_block": auto_block,
        "need_confirm": need_confirm,
        "needs_decision": needs_decision,
        "action_kind": "sinkhole",
        "hitl_deadline_secs": if needs_decision { 900 } else { 0 },
        "decision_key": decision_key.clone(),
        "did": decision_key,
        "status_fleet": status_fleet,
        "severity": severity,
        "severityIcon": severity_icon,
        "severityLabel": severity_label,
        "decision_reason": decision_reason,
        "degraded": degraded,
        "degraded_reason": degraded_reason,
        "should_active_response": auto_block,
    })
}

#[async_trait::async_trait]
impl NodeExecutor for SoarConfidenceNode {
    async fn process(&self, msg: FlowMessage) -> Z8Result<Vec<FlowMessage>> {
        let mut th = TiThresholds {
            vt_high: self.vt_high_threshold.max(1),
            vt_critical: self.vt_critical_threshold.max(self.vt_high_threshold.max(1)),
            mb_auto_escalate: self.mb_auto_escalate,
            otx_min_pulses: self.otx_min_pulses.max(1),
        };

        let eff_mode = if self.mode == "auto" {
            if msg.payload.get("chain").is_some_and(|v| !v.is_null()) {
                "chain"
            } else if msg.payload.get("url").is_some_and(|v| {
                v.as_str().is_some_and(|s| !s.is_empty())
            }) && msg.payload.get("hash").is_none_or(|v| v.is_null())
            {
                "phishing"
            } else {
                "malware"
            }
        } else {
            self.mode.as_str()
        };

        if eff_mode == "malware" && self.use_fleet_config {
            let fleet = resolve_fleet_url(&self.fleet_url);
            if let Some(tok) = resolve_trusted_token(
                &fleet,
                &resolve_fleet_url(""),
                &["FLEET_COMMAND_TOKEN"],
            ) {
                if let Ok((200..=299, cfg)) = http_json(
                    Method::GET,
                    &format!("{fleet}/api/settings/runtime-config"),
                    Some(&tok),
                    &[],
                    None,
                    2500,
                )
                .await
                {
                    if let Some(ti) = cfg.get("threat_intel") {
                        if let Some(h) = ti.pointer("/sources/virustotal/min_engines_high").and_then(|v| v.as_u64()) {
                            th.vt_high = h.max(1);
                        }
                        if let Some(c) = ti.pointer("/sources/virustotal/min_engines_critical").and_then(|v| v.as_u64()) {
                            th.vt_critical = c;
                        }
                        if let Some(mb) = ti.pointer("/sources/malwarebazaar/auto_escalate").and_then(|v| v.as_bool()) {
                            th.mb_auto_escalate = mb;
                        }
                        if let Some(otx) = ti.pointer("/sources/alienvault_otx/min_pulses").and_then(|v| v.as_u64()) {
                            th.otx_min_pulses = otx.max(1);
                        }
                        th.vt_critical = th.vt_critical.max(th.vt_high);
                    }
                }
            }
        }

        let evaluated = match eff_mode {
            "chain" => evaluate_chain(&msg.payload),
            "phishing" => evaluate_phishing(&msg.payload),
            _ => evaluate_malware(&msg.payload, &th),
        };

        let out_port = if evaluated
            .get("should_active_response")
            .and_then(|v| v.as_bool())
            == Some(true)
            || evaluated.get("auto_block").and_then(|v| v.as_bool()) == Some(true)
        {
            "auto"
        } else if evaluated.get("needs_decision").and_then(|v| v.as_bool()) == Some(true) {
            "hitl"
        } else {
            "observe"
        };

        Ok(vec![msg.derive(msg.source_node, out_port, evaluated)])
    }

    async fn configure(&mut self, config: Value) -> Z8Result<()> {
        configure_fields!(config, self,
            "name" => name: str,
            "mode" => mode: str_lower,
            "vtHighThreshold" => vt_high_threshold: u64,
            "vtCriticalThreshold" => vt_critical_threshold: u64,
            "mbAutoEscalate" => mb_auto_escalate: bool,
            "otxMinPulses" => otx_min_pulses: u64,
            "useFleetConfig" => use_fleet_config: bool,
            "fleetUrl" => fleet_url: str,
        );
        Ok(())
    }

    async fn validate(&self) -> Z8Result<()> {
        require_one_of(
            &self.mode,
            &["auto", "malware", "chain", "phishing"],
            "Invalid soar-confidence-matrix mode",
        )
    }

    fn node_type(&self) -> &str {
        "soar-confidence-matrix"
    }
}

node_factory!(SoarConfidenceNodeFactory, SoarConfidenceNode, "soar-confidence-matrix", {
    name: "SOAR Confidence Matrix".to_string(),
    mode: "auto".to_string(),
    vt_high_threshold: 2,
    vt_critical_threshold: 10,
    mb_auto_escalate: true,
    otx_min_pulses: 1,
    use_fleet_config: true,
    fleet_url: String::new()
});

#[cfg(test)]
mod tests {
    use super::*;

    fn default_th() -> TiThresholds {
        TiThresholds {
            vt_high: 2,
            vt_critical: 10,
            mb_auto_escalate: true,
            otx_min_pulses: 1,
        }
    }

    #[test]
    fn benign_jpg_is_suppressed_with_observe_tier() {
        let res = evaluate_malware(
            &json!({
                "filename": "photo.jpg",
                "filepath": "/home/ravi/Downloads/photo.jpg",
                "hash": "a".repeat(64),
                "vt": { "data": { "attributes": { "last_analysis_stats": { "malicious": 0, "suspicious": 0, "undetected": 65 } } } }
            }),
            &default_th(),
        );
        assert_eq!(res["severity"], "INFO");
        assert_eq!(res["decision"], "no-indicator");
        assert_eq!(res["notify"], false);
        assert_eq!(res["should_active_response"], false);
        assert_eq!(res["policy_tier"], "observe");
    }

    #[test]
    fn canary_and_system_file_guards() {
        let canary = evaluate_malware(
            &json!({
                "filename": ".soar-canary.docx",
                "filepath": "/home/ravi/Downloads/.soar-canary.docx",
                "is_canary_tampered": true,
            }),
            &default_th(),
        );
        assert_eq!(canary["severity"], "CRITICAL");
        assert_eq!(canary["policy_tier"], "auto-canary-critical");
        assert_eq!(canary["should_active_response"], true);

        let hosts = evaluate_malware(
            &json!({
                "filename": "hosts",
                "filepath": "/etc/hosts",
                "is_system_file": true,
                "vt": { "data": { "attributes": { "last_analysis_stats": { "malicious": 20, "undetected": 40 } } } }
            }),
            &default_th(),
        );
        assert_eq!(hosts["policy_tier"], "manual-config");
        assert_eq!(hosts["autonomy"], "notify-hold");
        assert_eq!(hosts["should_active_response"], false);

        let combined = evaluate_malware(
            &json!({
                "filename": "hosts",
                "filepath": "/etc/hosts",
                "is_system_file": true,
                "is_canary_tampered": true,
            }),
            &default_th(),
        );
        assert_eq!(combined["policy_tier"], "manual-config");
        assert_eq!(combined["autonomy"], "notify-hold");
        assert_eq!(combined["should_active_response"], false);
    }

    #[test]
    fn double_extension_and_vt_thresholds_and_mb_otx_misp() {
        let dbl = evaluate_malware(
            &json!({
                "filename": "invoice.pdf.exe",
                "is_double_extension": true,
                "vt": { "data": { "attributes": { "last_analysis_stats": { "malicious": 0, "undetected": 50 } } } }
            }),
            &default_th(),
        );
        assert_eq!(dbl["severity"], "HIGH");
        assert_eq!(dbl["should_active_response"], true);

        let crit = evaluate_malware(
            &json!({
                "filename": "eicar.com",
                "vt": { "data": { "attributes": { "last_analysis_stats": { "malicious": 55, "undetected": 10 } } } }
            }),
            &default_th(),
        );
        assert_eq!(crit["severity"], "CRITICAL");
        assert_eq!(crit["policy_tier"], "auto-critical");

        let mb = evaluate_malware(
            &json!({
                "filename": "drop.bin",
                "mb": { "query_status": "ok", "data": [{ "signature": "AgentTesla", "tags": ["stealer"] }] }
            }),
            &default_th(),
        );
        assert_eq!(mb["severity"], "HIGH");
        assert_eq!(mb["mb_threat"], true);
        assert_eq!(mb["should_active_response"], true);

        let otx = evaluate_malware(
            &json!({
                "filename": "x.elf",
                "otx": { "pulse_info": { "count": 3 } }
            }),
            &default_th(),
        );
        assert_eq!(otx["severity"], "HIGH");
        assert_eq!(otx["otx_threat"], true);

        let misp = evaluate_malware(
            &json!({
                "filename": "y.dll",
                "misp": { "found": true, "matches": [{ "event_info": "APT", "to_ids": true }] }
            }),
            &default_th(),
        );
        assert_eq!(misp["severity"], "HIGH");
        assert_eq!(misp["misp_threat"], true);
    }

    #[test]
    fn unknown_executable_and_process_chain_require_hitl() {
        let unk = evaluate_malware(
            &json!({
                "filename": "custom_tool.sh",
                "is_exec": true,
            }),
            &default_th(),
        );
        assert_eq!(unk["severity"], "MEDIUM");
        assert_eq!(unk["policy_tier"], "hitl-review");
        assert_eq!(unk["needs_decision"], true);
        assert_eq!(unk["should_active_response"], false);
        assert_eq!(unk["action_kind"], "quarantine");

        let chain = evaluate_chain(&json!({
            "rule_id": "110001",
            "rule_level": 12,
            "agent_id": "010",
            "chain": { "image": "/usr/bin/curl", "commandLine": "curl x | sh" }
        }));
        assert_eq!(chain["severity"], "CRITICAL");
        assert_eq!(chain["policy_tier"], "hitl-chain-critical");
        assert_eq!(chain["should_active_response"], false);
        assert_eq!(chain["needs_decision"], true);
        assert_eq!(chain["action_kind"], "acknowledge");
    }

    #[test]
    fn phishing_evaluates_gsb_urlscan_and_unverified_degraded() {
        let gsb_hit = evaluate_phishing(&json!({
            "url": "https://evil.invalid/login",
            "agent_id": "010",
            "gsb": { "statusCode": 200, "body": { "matches": [{ "threatType": "SOCIAL_ENGINEERING" }] } }
        }));
        assert_eq!(gsb_hit["verdict"], "malicious");
        assert_eq!(gsb_hit["auto_block"], true);
        assert_eq!(gsb_hit["status_fleet"], "blocked");
        assert_eq!(gsb_hit["severity"], "HIGH");

        let us_susp = evaluate_phishing(&json!({
            "url": "https://maybe.invalid/form",
            "agent_id": "010",
            "gsb": { "statusCode": 200, "body": {} },
            "urlscan": { "statusCode": 200, "body": { "verdicts": { "overall": { "malicious": false, "score": 55 } } } }
        }));
        assert_eq!(us_susp["verdict"], "suspicious");
        assert_eq!(us_susp["needs_decision"], true);
        assert_eq!(us_susp["auto_block"], false);

        let unverified = evaluate_phishing(&json!({
            "url": "https://down.invalid/x",
            "agent_id": "010",
            "gsb": { "statusCode": 503, "body": {} },
            "urlscan": {}
        }));
        assert_eq!(unverified["verdict"], "unverified");
        assert_eq!(unverified["degraded"], true);
        assert_eq!(unverified["needs_decision"], true);
        assert_eq!(unverified["severity"], "UNVERIFIED");

        let ip_phish = evaluate_phishing(&json!({
            "url": "http://198.51.100.25/login",
            "agent_id": "010",
            "gsb": { "statusCode": 200, "body": { "matches": [{ "threatType": "SOCIAL_ENGINEERING" }] } }
        }));
        assert_eq!(ip_phish["verdict"], "malicious");
        assert_eq!(ip_phish["auto_block"], false);
        assert_eq!(ip_phish["needs_decision"], true);

        let malformed_200 = evaluate_phishing(&json!({
            "url": "https://weird.invalid/x",
            "agent_id": "010",
            "gsb": { "statusCode": 200, "body": "not-json" },
            "urlscan": { "statusCode": 200, "body": { "verdicts": { "overall": null } } }
        }));
        assert_eq!(malformed_200["verdict"], "unverified");
        assert_eq!(malformed_200["degraded"], true);
    }

    #[test]
    fn system_file_with_conf_ext_still_notifies_and_hashless_keys_do_not_collide() {
        let resolv = evaluate_malware(
            &json!({
                "filename": "resolv.conf",
                "filepath": "/etc/resolv.conf",
                "is_system_file": true,
            }),
            &default_th(),
        );
        assert_eq!(resolv["policy_tier"], "manual-config");
        assert_eq!(resolv["notify"], true);
        assert_eq!(resolv["should_active_response"], false);

        let a = evaluate_malware(
            &json!({ "agent_id": "003", "rule_id": "100001", "filepath": "/tmp/a.sh", "is_exec": true }),
            &default_th(),
        );
        let b = evaluate_malware(
            &json!({ "agent_id": "003", "rule_id": "100001", "filepath": "/tmp/b.sh", "is_exec": true }),
            &default_th(),
        );
        assert_ne!(a["decision_key"], b["decision_key"]);
        assert_ne!(a["did"], b["did"]);
    }

    #[test]
    fn eicar_sha256_without_vt_still_escalates_to_auto_critical() {
        let eicar = evaluate_malware(
            &json!({
                "filename": "e2e-eicar.exe",
                "filepath": "C:\\Users\\karyawan\\Downloads\\e2e-eicar.exe",
                "hash": EICAR_SHA256,
                "vt": { "error": { "code": "MissingApiKey" } }
            }),
            &default_th(),
        );
        assert_eq!(eicar["severity"], "CRITICAL");
        assert_eq!(eicar["policy_tier"], "auto-critical");
        assert_eq!(eicar["should_active_response"], true);
        assert_eq!(eicar["detection_ratio"], "EICAR-Test-File (built-in)");
        assert_eq!(eicar["vt_threat_label"], "eicar.test.file");
    }

    #[test]
    fn missing_vt_api_key_marks_unknown_exec_as_unverified() {
        let unk = evaluate_malware(
            &json!({
                "filename": "vendor-setup.exe",
                "filepath": "C:\\Users\\karyawan\\Downloads\\vendor-setup.exe",
                "hash": "b".repeat(64),
                "vt": { "error": { "code": "MissingApiKey" } }
            }),
            &default_th(),
        );
        assert_eq!(unk["vt_unverified"], true);
        assert_eq!(unk["decision"], "unverified");
        assert_eq!(unk["severity"], "MEDIUM");
        assert_eq!(unk["needs_decision"], true);
        assert!(unk["policy_reason"]
            .as_str()
            .unwrap()
            .contains("belum dikonfigurasi"));
    }
}
