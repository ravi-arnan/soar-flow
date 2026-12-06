//! Background recorder that persists flow execution history (FUNC-008).
//!
//! The engine broadcasts execution events regardless of trigger source (API or
//! hooks). This task subscribes to that stream and writes each run's start and
//! completion into the `executions` table via [`ExecutionRepository`], so the
//! last-run status of a flow survives after it leaves the in-memory active set.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::broadcast::error::RecvError;
use tokio::sync::broadcast::Receiver;
use tracing::{debug, warn};
use uuid::Uuid;
use z8run_core::engine::EngineEvent;
use z8run_storage::repository::ExecutionRepository;

/// Spawns the recorder task. It runs for the lifetime of the process.
pub fn spawn(mut events: Receiver<EngineEvent>, executions: Arc<dyn ExecutionRepository>) {
    tokio::spawn(async move {
        // trace_id -> execution row id, for correlating start with completion.
        let mut in_flight: HashMap<Uuid, Uuid> = HashMap::new();
        // trace_id -> per-node status, duration, and redacted output/error logs.
        let mut node_logs: HashMap<Uuid, serde_json::Map<String, serde_json::Value>> =
            HashMap::new();

        loop {
            match events.recv().await {
                Ok(EngineEvent::FlowStarted { flow_id, trace_id }) => {
                    match executions.record_start(flow_id, trace_id).await {
                        Ok(execution_id) => {
                            in_flight.insert(trace_id, execution_id);
                            node_logs.entry(trace_id).or_default();
                        }
                        Err(e) => warn!(error = %e, %flow_id, "Failed to record execution start"),
                    }
                }
                Ok(EngineEvent::NodeStarted {
                    trace_id, node_id, ..
                }) => {
                    node_logs.entry(trace_id).or_default().insert(
                        node_id.to_string(),
                        serde_json::json!({ "status": "running" }),
                    );
                }
                Ok(EngineEvent::NodeCompleted {
                    trace_id,
                    node_id,
                    duration_us,
                    output_preview,
                    ..
                }) => {
                    let mut entry = serde_json::json!({
                        "status": "completed",
                        "duration_us": duration_us,
                    });
                    if let Some(preview) = output_preview {
                        entry["output"] = preview;
                    }
                    node_logs
                        .entry(trace_id)
                        .or_default()
                        .insert(node_id.to_string(), entry);
                }
                Ok(EngineEvent::NodeSkipped {
                    trace_id, node_id, ..
                }) => {
                    node_logs.entry(trace_id).or_default().insert(
                        node_id.to_string(),
                        serde_json::json!({ "status": "skipped" }),
                    );
                }
                Ok(EngineEvent::NodeError {
                    trace_id,
                    node_id,
                    error,
                    ..
                }) => {
                    node_logs.entry(trace_id).or_default().insert(
                        node_id.to_string(),
                        serde_json::json!({
                            "status": "error",
                            "error": error,
                        }),
                    );
                }
                Ok(EngineEvent::FlowCompleted {
                    trace_id,
                    duration_ms,
                    ..
                }) => {
                    let logs = node_logs
                        .remove(&trace_id)
                        .map(serde_json::Value::Object);
                    if let Some(execution_id) = in_flight.remove(&trace_id) {
                        if let Err(e) = executions
                            .record_completion_with_logs(
                                execution_id,
                                "completed",
                                duration_ms,
                                None,
                                logs.as_ref(),
                            )
                            .await
                        {
                            warn!(error = %e, "Failed to record execution completion");
                        }
                    }
                }
                Ok(EngineEvent::FlowError {
                    trace_id, error, ..
                }) => {
                    let logs = node_logs
                        .remove(&trace_id)
                        .map(serde_json::Value::Object);
                    if let Some(execution_id) = in_flight.remove(&trace_id) {
                        if let Err(e) = executions
                            .record_completion_with_logs(
                                execution_id,
                                "error",
                                0,
                                Some(&error),
                                logs.as_ref(),
                            )
                            .await
                        {
                            warn!(error = %e, "Failed to record execution error");
                        }
                    }
                }
                Ok(EngineEvent::FlowStopped {
                    trace_id,
                    duration_ms,
                    ..
                }) => {
                    let logs = node_logs
                        .remove(&trace_id)
                        .map(serde_json::Value::Object);
                    if let Some(execution_id) = in_flight.remove(&trace_id) {
                        if let Err(e) = executions
                            .record_completion_with_logs(
                                execution_id,
                                "stopped",
                                duration_ms,
                                None,
                                logs.as_ref(),
                            )
                            .await
                        {
                            warn!(error = %e, "Failed to record stopped execution");
                        }
                    }
                }
                Ok(_) => {}
                Err(RecvError::Lagged(n)) => {
                    // Runs whose terminal event was dropped stay "running"
                    // until the next start reconciles them.
                    warn!(
                        missed = n,
                        "Execution recorder lagged; some runs may be unrecorded"
                    );
                }
                Err(RecvError::Closed) => {
                    debug!("Engine event stream closed; execution recorder stopping");
                    break;
                }
            }
        }
    });
}
