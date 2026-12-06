//! Integration tests for SOAR compatibility routes (`/healthz`,
//! `/webhook/{slug}` with `X-SOAR-Webhook-Secret`, async `onReceived`),
//! cron-trigger deployment persistence, and per-node execution `node_logs`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;

use z8run_api::{build_router, state::AppState};
use z8run_storage::credential_vault::SqliteCredentialVault;
use z8run_storage::sqlite::SqliteStorage;

async fn setup_app() -> (Router, Arc<AppState>) {
    for var in [
        "Z8_RATE_LIMIT_API",
        "Z8_RATE_LIMIT_AUTH",
        "Z8_RATE_LIMIT_HOOK",
    ] {
        std::env::set_var(var, "0");
    }
    std::env::set_var("SOAR_WEBHOOK_SECRET", "top-secret-soar-key");

    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("connect in-memory sqlite");
    let storage = Arc::new(SqliteStorage::from_pool(pool.clone()));
    storage.migrate().await.expect("migrate");
    let vault = Arc::new(SqliteCredentialVault::new(pool, "test-vault-secret"));

    let state = Arc::new(AppState::new(
        storage.clone(),
        storage.clone(),
        storage,
        vault,
        "integration-test-jwt-secret".to_string(),
        0,
    ));
    z8run_core::nodes::register_builtin_nodes(&state.engine).await;
    (build_router(Arc::clone(&state)), state)
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    extra_header: Option<(&str, &str)>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = bearer {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    if let Some((k, v)) = extra_header {
        req = req.header(k, v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();

    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn register_user(app: &Router, name: &str) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/auth/register")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "email": format!("{name}@example.com"),
                "username": name,
                "password": "password123",
            })
            .to_string(),
        ))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cookie = res
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("z8_session=")
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn soar_webhook_compat_healthz_cron_and_node_logs() {
    let (app, state) = setup_app().await;

    // 1. /healthz works without auth
    let (status, health) = send(&app, "GET", "/healthz", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["status"], "ok");

    let token = register_user(&app, "soar_admin").await;

    // 2. Create & deploy a webhook flow with responseMode=onReceived + 180ms delay
    let (status, created) = send(
        &app,
        "POST",
        "/api/v1/flows",
        Some(&token),
        None,
        Some(json!({"name": "soar-malware-compat"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let flow_id = created["id"].as_str().unwrap().to_string();

    let nodes = vec![
        json!({
            "id": "wh",
            "data": {
                "type": "webhook-trigger",
                "label": "Webhook",
                "config": { "method": "POST", "path": "/wazuh-alert", "responseMode": "onReceived" }
            }
        }),
        json!({
            "id": "wait",
            "data": {
                "type": "delay",
                "label": "Delay",
                "config": { "delayMs": 180 }
            }
        }),
        json!({
            "id": "dbg",
            "data": {
                "type": "debug",
                "label": "Debug",
                "config": {}
            }
        }),
    ];
    let edges = vec![
        json!({"source": "wh", "target": "wait"}),
        json!({"source": "wait", "target": "dbg"}),
    ];

    let (status, _) = send(
        &app,
        "PUT",
        &format!("/api/v1/flows/{flow_id}"),
        Some(&token),
        None,
        Some(json!({"canvas_nodes": nodes, "canvas_edges": edges})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, start_resp) = send(
        &app,
        "POST",
        &format!("/api/v1/flows/{flow_id}/start"),
        Some(&token),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(start_resp["status"], "deployed");

    // 3. Secret validation: missing or wrong header -> 401
    let (status, _) = send(
        &app,
        "POST",
        "/webhook/wazuh-alert",
        None,
        None,
        Some(json!({"rule": {"id": "100001"}})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(
        &app,
        "POST",
        "/webhook/wazuh-alert",
        None,
        Some(("x-soar-webhook-secret", "wrong")),
        Some(json!({"rule": {"id": "100001"}})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 4. Unknown slug with valid secret -> 404
    let (status, _) = send(
        &app,
        "POST",
        "/webhook/does-not-exist",
        None,
        Some(("x-soar-webhook-secret", "top-secret-soar-key")),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 5. Valid webhook returns immediately (< 120ms) despite 180ms delay node
    let t0 = Instant::now();
    let (status, wh_resp) = send(
        &app,
        "POST",
        "/webhook/wazuh-alert",
        None,
        Some(("x-soar-webhook-secret", "top-secret-soar-key")),
        Some(json!({"rule": {"id": "100001"}, "token": "sensitive-should-redact"})),
    )
    .await;
    let elapsed = t0.elapsed();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(wh_resp["message"], "Workflow was started");
    assert!(
        elapsed < Duration::from_millis(120),
        "onReceived should return immediately without waiting for delay node (took {elapsed:?})"
    );

    // 6. Wait for background completion and verify executions.node_logs persisted
    let mut completed_exec: Option<Value> = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (st, hist) = send(
            &app,
            "GET",
            &format!("/api/v1/flows/{flow_id}/executions"),
            Some(&token),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        if let Some(first) = hist["executions"].as_array().and_then(|a| a.first()) {
            if first["status"] == "completed" {
                completed_exec = Some(first.clone());
                break;
            }
        }
    }
    let exec = completed_exec.expect("background webhook execution did not complete in time");
    let logs = exec["node_logs"].as_object().expect("node_logs map");
    assert_eq!(
        logs.len(),
        3,
        "expected all 3 nodes recorded in node_logs: {logs:?}"
    );
    assert!(logs
        .values()
        .all(|v| v["status"] == "completed" && v["duration_us"].is_u64()));

    // 7. Cron-trigger flow deploys into flow_deployments rather than running once and undeploying
    let (status, cron_created) = send(
        &app,
        "POST",
        "/api/v1/flows",
        Some(&token),
        None,
        Some(json!({"name": "soar-cron-sla"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cron_id = cron_created["id"].as_str().unwrap().to_string();

    let cron_nodes = vec![
        json!({
            "id": "cron1",
            "data": {
                "type": "cron-trigger",
                "label": "Every 5m",
                "config": { "cron": "*/5 * * * *", "timezone": "Asia/Makassar" }
            }
        }),
        json!({
            "id": "dbg1",
            "data": { "type": "debug", "label": "Debug", "config": {} }
        }),
    ];
    let cron_edges = vec![json!({"source": "cron1", "target": "dbg1"})];
    let (status, _) = send(
        &app,
        "PUT",
        &format!("/api/v1/flows/{cron_id}"),
        Some(&token),
        None,
        Some(json!({"canvas_nodes": cron_nodes, "canvas_edges": cron_edges})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, cron_start) = send(
        &app,
        "POST",
        &format!("/api/v1/flows/{cron_id}/start"),
        Some(&token),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cron_start["status"], "deployed");
    assert_eq!(cron_start["scheduled"], true);

    let deps = state.storage.list_deployments().await.unwrap();
    assert!(
        deps.iter().any(|(fid, _, _)| fid.to_string() == cron_id),
        "cron-trigger flow must persist in flow_deployments"
    );

    std::env::remove_var("SOAR_WEBHOOK_SECRET");
}
