//! Background recorder that persists flow execution history (FUNC-008).
//!
//! The engine broadcasts execution events regardless of trigger source (API or
//! hooks). This task subscribes to that stream and writes each run's start and
//! completion into the `executions` table via [`ExecutionRepository`], so the
//! last-run status of a flow survives after it leaves the in-memory active set.

use std::collections::{HashMap, HashSet, VecDeque};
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
        // Bounded set of completed trace_ids to ignore late node events after terminal state.
        let mut finished_set: HashSet<Uuid> = HashSet::new();
        let mut finished_order: VecDeque<Uuid> = VecDeque::new();
        const MAX_FINISHED: usize = 1024;

        let mark_finished = |trace_id: Uuid,
                             finished_set: &mut HashSet<Uuid>,
                             finished_order: &mut VecDeque<Uuid>| {
            if finished_set.insert(trace_id) {
                finished_order.push_back(trace_id);
                while finished_order.len() > MAX_FINISHED {
                    if let Some(old) = finished_order.pop_front() {
                        finished_set.remove(&old);
                    }
                }
            }
        };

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
                    if !finished_set.contains(&trace_id) {
                        node_logs.entry(trace_id).or_default().insert(
                            node_id.to_string(),
                            serde_json::json!({ "status": "running" }),
                        );
                    }
                }
                Ok(EngineEvent::NodeCompleted {
                    trace_id,
                    node_id,
                    duration_us,
                    output_preview,
                    ..
                }) => {
                    if !finished_set.contains(&trace_id) {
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
                }
                Ok(EngineEvent::NodeSkipped {
                    trace_id, node_id, ..
                }) => {
                    if !finished_set.contains(&trace_id) {
                        node_logs.entry(trace_id).or_default().insert(
                            node_id.to_string(),
                            serde_json::json!({ "status": "skipped" }),
                        );
                    }
                }
                Ok(EngineEvent::NodeError {
                    trace_id,
                    node_id,
                    error,
                    ..
                }) => {
                    if !finished_set.contains(&trace_id) {
                        node_logs.entry(trace_id).or_default().insert(
                            node_id.to_string(),
                            serde_json::json!({
                                "status": "error",
                                "error": error,
                            }),
                        );
                    }
                }
                Ok(EngineEvent::FlowCompleted {
                    trace_id,
                    duration_ms,
                    ..
                }) => {
                    mark_finished(trace_id, &mut finished_set, &mut finished_order);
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
                    mark_finished(trace_id, &mut finished_set, &mut finished_order);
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
                    mark_finished(trace_id, &mut finished_set, &mut finished_order);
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
                    // until the next start reconciles them; prune orphan node_logs.
                    node_logs.retain(|tid, _| in_flight.contains_key(tid));
                    warn!(
                        missed = n,
                        retained_logs = node_logs.len(),
                        "Execution recorder lagged; pruned orphan node_logs"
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
