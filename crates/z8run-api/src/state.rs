//! Application shared state.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use uuid::Uuid;
use z8run_core::engine::FlowEngine;
use z8run_core::nodes::http_out::{self, WebhookResponders};
use z8run_storage::credential_vault::CredentialVault;
use z8run_storage::repository::{ExecutionRepository, FlowRepository, UserRepository};

/// Global application state, shared between handlers.
pub struct AppState {
    /// Flow engine.
    pub engine: FlowEngine,
    /// Storage backend (SQLite or PostgreSQL).
    pub storage: Arc<dyn FlowRepository>,
    /// User storage backend for authentication.
    pub user_storage: Arc<dyn UserRepository>,
    /// Execution-history storage (records flow runs).
    pub executions: Arc<dyn ExecutionRepository>,
    /// Credential vault for storing encrypted secrets.
    pub vault: Arc<dyn CredentialVault>,
    /// Secret for signing JWT tokens.
    pub jwt_secret: String,
    /// Server port.
    pub port: u16,
    /// Hook response channels keyed by trace_id.
    pub webhook_responders: WebhookResponders,
    /// Body, concurrency and time limits for public hooks (A-06).
    pub hook_limits: crate::hook_limits::HookLimits,
    /// Per-flow monotonic deployment epoch to prevent stop/cron launch races.
    deployment_epochs: Mutex<HashMap<Uuid, u64>>,
    /// WASM plugins registered with the engine, listed in the editor.
    plugin_nodes: std::sync::RwLock<Vec<z8run_runtime::PluginManifest>>,
}

impl AppState {
    pub fn new(
        storage: Arc<dyn FlowRepository>,
        user_storage: Arc<dyn UserRepository>,
        executions: Arc<dyn ExecutionRepository>,
        vault: Arc<dyn CredentialVault>,
        jwt_secret: String,
        port: u16,
    ) -> Self {
        let responders: WebhookResponders = Arc::new(RwLock::new(HashMap::new()));
        // Initialize the global responder map so http-out nodes can access it
        http_out::init_webhook_responders(Arc::clone(&responders));

        let engine = FlowEngine::new();

        // Persist execution history: a background task subscribes to engine
        // events and records each run's start/completion (FUNC-008). It covers
        // every trigger source (API and hooks) since all execution flows
        // through the same event stream.
        crate::execution_recorder::spawn(engine.subscribe_events(), Arc::clone(&executions));

        Self {
            engine,
            storage,
            user_storage,
            executions,
            vault,
            jwt_secret,
            port,
            webhook_responders: responders,
            hook_limits: crate::hook_limits::HookLimits::from_env(),
            deployment_epochs: Mutex::new(HashMap::new()),
            plugin_nodes: std::sync::RwLock::new(Vec::new()),
        }
    }

    pub fn deployment_epoch(&self, flow_id: Uuid) -> u64 {
        *self
            .deployment_epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&flow_id)
            .unwrap_or(&0)
    }

    pub fn bump_deployment_epoch(&self, flow_id: Uuid) {
        let mut map = self
            .deployment_epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(flow_id).or_insert(0);
        *entry = entry.wrapping_add(1);
    }

    /// Records the plugins registered with the engine at startup.
    pub fn set_plugin_nodes(&self, plugins: Vec<z8run_runtime::PluginManifest>) {
        *self.plugin_nodes.write().unwrap_or_else(|e| e.into_inner()) = plugins;
    }

    /// Plugins registered with the engine.
    pub fn plugin_nodes(&self) -> Vec<z8run_runtime::PluginManifest> {
        self.plugin_nodes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}
