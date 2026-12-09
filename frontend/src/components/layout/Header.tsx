import { flowsApi } from "@/api/flows";
import { Str8FlowLogo } from "@/components/ui/Str8FlowLogo";
import { useEngineStore } from "@/hooks/useEngineSocket";
import { useFlowStore } from "@/stores/flowStore";
import { useReactFlow } from "@xyflow/react";
import {
  AlertTriangle,
  Check,
  ChevronLeft,
  Loader2,
  Play,
  Save,
  Square,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

export function Header() {
  const flowName = useFlowStore((s) => s.flowName);
  const flowId = useFlowStore((s) => s.flowId);
  const saving = useFlowStore((s) => s.saving);
  const dirty = useFlowStore((s) => s.dirty);
  const saveError = useFlowStore((s) => s.saveError);
  const loadError = useFlowStore((s) => s.loadError);
  const saveFlow = useFlowStore((s) => s.saveFlow);
  const setFlowName = useFlowStore((s) => s.setFlowName);
  const running = useEngineStore((s) => s.running);
  const deployed = useFlowStore((s) => s.deployed);
  const setDeployed = useFlowStore((s) => s.setDeployed);
  // A deployed hook flow is idle between requests, so it must be stoppable
  // even when nothing is executing right now.
  const canStop = running || deployed;
  const wsConnected = useEngineStore((s) => s.connected);
  const reactFlow = useReactFlow();

  const [editing, setEditing] = useState(false);
  const [editValue, setEditValue] = useState(flowName);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (editing && inputRef.current) {
      inputRef.current.focus();
      inputRef.current.select();
    }
  }, [editing]);

  const handleSave = useCallback(() => {
    const viewport = reactFlow.getViewport();
    saveFlow(viewport);
  }, [reactFlow, saveFlow]);

  const commitRename = () => {
    const trimmed = editValue.trim();
    if (trimmed && trimmed !== flowName) {
      setFlowName(trimmed);
    }
    setEditing(false);
  };

  return (
    <header className="h-12 bg-white border-b border-[#D3DAE6] flex items-center justify-between px-4 sticky top-0 z-40">
      {/* Left: nav + flow name */}
      <div className="flex items-center gap-2.5">
        <Link
          to="/"
          className="p-1.5 hover:bg-[#F5F7FA] rounded-[4px] transition-colors text-[#535966] hover:text-[#1A1C21]"
          title="Back to flows"
        >
          <ChevronLeft size={18} />
        </Link>
        <div className="flex items-center gap-2">
          <Str8FlowLogo size="sm" subtitle="Editor" />
          <span className="text-[#D3DAE6]">|</span>
          {editing ? (
            <input
              ref={inputRef}
              value={editValue}
              onChange={(e) => setEditValue(e.target.value)}
              onBlur={commitRename}
              onKeyDown={(e) => {
                if (e.key === "Enter") commitRename();
                if (e.key === "Escape") {
                  setEditValue(flowName);
                  setEditing(false);
                }
              }}
              className="text-sm font-semibold text-[#1A1C21] bg-white border border-[#006BB4]
                rounded-[4px] px-2 py-0.5 outline-none w-48"
            />
          ) : (
            <span
              className="text-sm font-semibold text-[#1A1C21] cursor-pointer hover:text-[#006BB4]
                px-2 py-0.5 rounded-[4px] hover:bg-[#F5F7FA] transition-colors"
              onDoubleClick={() => {
                setEditValue(flowName);
                setEditing(true);
              }}
              title="Double-click to rename"
            >
              {flowName}
            </span>
          )}
          {dirty && (
            <span className="text-[11px] font-medium text-[#935E00] ml-1">
              (unsaved)
            </span>
          )}
        </div>

        {/* Connection status */}
        <div className="flex items-center gap-1.5 ml-3">
          <div
            className={`w-2 h-2 rounded-full ${wsConnected ? "bg-[#017D73]" : "bg-[#BD271E]"}`}
          />
          <span className="text-[11px] text-[#69707D]">
            {wsConnected ? "Connected" : "Disconnected"}
          </span>
        </div>

        {deployed && (
          <span
            className="ml-2 px-2 py-0.5 text-[11px] font-medium rounded-[4px] bg-[#E6F5F3] text-[#017D73] border border-[#B3DFDA]"
            title="Public hooks are live. Stop to take them offline."
          >
            Deployed
          </span>
        )}
      </div>

      {/* Right: actions */}
      <div className="flex items-center gap-2">
        {loadError && (
          <div
            role="alert"
            className="flex items-center gap-1.5 max-w-xs px-2.5 py-1 text-xs text-[#BD271E]
              bg-[#FBEAE9] border border-[#E8B8B5] rounded-[4px]"
            title={loadError}
          >
            <AlertTriangle
              size={14}
              className="text-[#BD271E] flex-shrink-0"
              aria-hidden="true"
            />
            <span className="truncate">Load failed: {loadError}</span>
          </div>
        )}
        {saveError && (
          <div
            role="alert"
            className="flex items-center gap-1.5 max-w-xs px-2.5 py-1 text-xs text-[#BD271E]
              bg-[#FBEAE9] border border-[#E8B8B5] rounded-[4px]"
            title={saveError}
          >
            <AlertTriangle
              size={14}
              className="text-[#BD271E] flex-shrink-0"
              aria-hidden="true"
            />
            <span className="truncate">Save failed: {saveError}</span>
          </div>
        )}
        <button
          type="button"
          onClick={handleSave}
          disabled={saving || !dirty}
          className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-[4px] transition-colors ${
            dirty
              ? "text-white bg-[#006BB4] hover:bg-[#00538C]"
              : "text-[#69707D] bg-[#F5F7FA] border border-[#D3DAE6]"
          } ${saving ? "opacity-60 cursor-wait" : ""}`}
        >
          {saving ? (
            <Loader2 size={14} className="animate-spin" />
          ) : !dirty ? (
            <Check size={14} className="text-[#017D73]" />
          ) : (
            <Save size={14} />
          )}
          <span>{saving ? "Saving..." : dirty ? "Save" : "Saved"}</span>
        </button>
        <button
          type="button"
          disabled={running || !flowId}
          onClick={async () => {
            if (!flowId) return;
            // Auto-save before deploy
            if (dirty) {
              await saveFlow(reactFlow.getViewport());
            }
            try {
              // Clear old mapping so new events get queued until fresh map arrives
              useEngineStore.getState().setNodeMap({});
              const res = await flowsApi.start(flowId);
              // Hook flows stay live after deploy; run-once flows don't.
              setDeployed(res.status === "deployed");
              if (res.node_map) {
                useEngineStore.getState().setNodeMap(res.node_map);
              }
              // Log registered routes for visibility
              if (res.routes && res.routes.length > 0) {
                const port =
                  window.location.port === "5173"
                    ? "7700"
                    : window.location.port;
                const base = `${window.location.protocol}//${window.location.hostname}:${port}`;
                const routeList = res.routes
                  .map(
                    (r: { method: string; path: string }) =>
                      `  ${r.method} ${base}${r.path}`,
                  )
                  .join("\n");
                useEngineStore.getState().addLog({
                  type: "routes_registered",
                  flow_id: flowId,
                  routes: routeList,
                } as never);
              }
            } catch (err) {
              console.error("Deploy failed:", err);
            }
          }}
          className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-[4px] transition-colors ${
            running
              ? "bg-[#E6F5F3] text-[#017D73] border border-[#B3DFDA] cursor-wait"
              : "bg-[#017D73] hover:bg-[#01645C] text-white"
          }`}
        >
          {running ? (
            <Loader2 size={14} className="animate-spin" />
          ) : (
            <Play size={14} />
          )}
          <span>{running ? "Running..." : "Deploy"}</span>
        </button>
        <button
          type="button"
          disabled={!canStop || !flowId}
          title={
            deployed ? "Stop and take the public hooks offline" : undefined
          }
          onClick={async () => {
            if (!flowId) return;
            try {
              await flowsApi.stop(flowId);
              setDeployed(false);
            } catch (err) {
              console.error("Stop failed:", err);
            }
          }}
          className={`flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-[4px] transition-colors ${
            canStop
              ? "text-[#BD271E] hover:bg-[#FBEAE9] border border-[#E8B8B5]"
              : "text-[#8A94A6] border border-transparent cursor-not-allowed"
          }`}
        >
          <Square size={14} />
          <span>Stop</span>
        </button>
      </div>
    </header>
  );
}
