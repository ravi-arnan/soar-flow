import { flowsApi } from "@/api/flows";
import { Str8FlowLogo } from "@/components/ui/Str8FlowLogo";
import { WuiIcon } from "@/components/ui/WuiIcon";
import { useAuthStore } from "@/stores/authStore";
import { useFlowListStore } from "@/stores/flowListStore";
import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

/** Badge colors per (last-execution) status (OUI/WUI light theme). */
const STATUS_BADGE: Record<string, string> = {
  running: "bg-[#EBF5FB] text-[#006BB4] border border-[#B7D7EE]",
  completed: "bg-[#E6F5F3] text-[#017D73] border border-[#B3DFDA]",
  error: "bg-[#FBEAE9] text-[#BD271E] border border-[#E8B8B5]",
  stopped: "bg-[#FFF7E6] text-[#935E00] border border-[#F4D58D]",
};

function statusBadgeClass(status: string): string {
  return (
    STATUS_BADGE[status] ??
    "bg-[#F5F7FA] text-[#535966] border border-[#D3DAE6]"
  );
}

export function FlowListPage() {
  const { flows, loading, fetchFlows, createFlow, deleteFlow } =
    useFlowListStore();
  const { logout, user } = useAuthStore();
  const navigate = useNavigate();
  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<{
    id: string;
    name: string;
  } | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    fetchFlows();
  }, [fetchFlows]);

  const handleCreate = async () => {
    if (!newName.trim()) return;
    const id = await createFlow(newName.trim());
    setShowCreate(false);
    setNewName("");
    navigate(`/flow/${id}`);
  };

  const handleExport = async (
    e: React.MouseEvent,
    flowId: string,
    flowName: string,
  ) => {
    e.stopPropagation();
    try {
      const data = await flowsApi.export(flowId);
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${flowName.replace(/[^a-zA-Z0-9_-]/g, "_")}.z8flow.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      console.error("Export failed:", err);
    }
  };

  const handleImport = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const data = JSON.parse(text);
      if (!data.flow) {
        alert("Invalid str8-flow export file");
        return;
      }
      const result = await flowsApi.import(data);
      await fetchFlows();
      navigate(`/flow/${result.id}`);
    } catch (err) {
      console.error("Import failed:", err);
      alert(
        "Failed to import flow. Make sure the file is a valid str8-flow export.",
      );
    }
    // Reset input so the same file can be re-imported
    if (fileInputRef.current) fileInputRef.current.value = "";
  };

  return (
    <div className="min-h-screen bg-[#FAFBFD]">
      {/* Hidden file input for import */}
      <input
        ref={fileInputRef}
        type="file"
        accept=".json,.z8flow.json"
        className="hidden"
        onChange={handleImport}
      />

      {/* Top bar (matches Str8Header) */}
      <header className="h-12 bg-white border-b border-[#D3DAE6] sticky top-0 z-40">
        <div className="max-w-6xl mx-auto h-full px-6 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Str8FlowLogo size="sm" subtitle="Workflows" />
          </div>
          <div className="flex items-center gap-2">
            {user && (
              <span className="text-xs text-[#69707D] mr-1 hidden sm:inline">
                {user.email}
              </span>
            )}
            <Link
              to="/vault"
              className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#343741] hover:text-[#006BB4] hover:bg-[#F5F7FA] border border-[#D3DAE6] rounded-[4px] transition-colors"
              title="Credential Vault"
            >
              <WuiIcon type="lock" size={14} />
              <span className="hidden sm:inline">Vault</span>
            </Link>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#343741] hover:bg-[#F5F7FA]
                rounded-[4px] transition-colors border border-[#D3DAE6] bg-white"
              title="Import flow from JSON"
            >
              <WuiIcon type="folderOpen" size={14} />
              Import
            </button>
            <button
              type="button"
              onClick={() => setShowCreate(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-[#006BB4] hover:bg-[#00538C]
                text-white text-xs font-medium rounded-[4px] transition-colors"
            >
              <WuiIcon type="plus" size={14} />
              New Flow
            </button>
            <button
              type="button"
              onClick={logout}
              className="p-1.5 text-[#535966] hover:text-[#BD271E] hover:bg-[#F5F7FA] rounded-[4px] transition-colors"
              title="Sign out"
            >
              <WuiIcon type="exit" size={15} />
            </button>
          </div>
        </div>
      </header>

      {/* Content */}
      <div className="max-w-6xl mx-auto px-6 py-6">
        <div className="flex items-center justify-between mb-5">
          <div>
            <h1 className="text-lg font-semibold text-[#1A1C21]">
              SOAR Workflows
            </h1>
            <p className="text-xs text-[#69707D] mt-0.5">
              Playbook otomasi deteksi malware, phishing, HITL Telegram, dan
              eskalasi SLA
            </p>
          </div>
          <span className="text-xs text-[#535966] bg-white border border-[#D3DAE6] rounded-[4px] px-2.5 py-1">
            {flows.length} workflow
          </span>
        </div>

        {/* Create dialog */}
        {showCreate && (
          <div className="mb-5 bg-white border border-[#D3DAE6] rounded-[4px] p-4 shadow-[0_1px_3px_rgba(0,0,0,0.04)]">
            <h3 className="text-sm font-semibold text-[#1A1C21] mb-3">
              Create New Flow
            </h3>
            <div className="flex gap-2.5">
              <input
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleCreate()}
                placeholder="Flow name..."
                className="flex-1 bg-white border border-[#D3DAE6] rounded-[4px] px-3 py-1.5
                  text-sm text-[#1A1C21] placeholder-[#8A94A6] focus:outline-none
                  focus:border-[#006BB4]"
              />
              <button
                type="button"
                onClick={handleCreate}
                className="px-4 py-1.5 bg-[#006BB4] hover:bg-[#00538C] text-white text-sm font-medium
                  rounded-[4px] transition-colors"
              >
                Create
              </button>
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="px-4 py-1.5 text-[#535966] hover:bg-[#F5F7FA] border border-[#D3DAE6] text-sm
                  rounded-[4px] transition-colors"
              >
                Cancel
              </button>
            </div>
          </div>
        )}

        {/* Flow list */}
        {loading ? (
          <div className="text-center text-[#69707D] py-20">
            Loading flows...
          </div>
        ) : flows.length === 0 ? (
          <div className="text-center py-16 bg-white border border-[#D3DAE6] rounded-[4px]">
            <div className="w-12 h-12 rounded-full bg-[#F5F7FA] border border-[#E9EDF3] flex items-center justify-center mx-auto mb-3">
              <WuiIcon type="play" size={20} className="text-[#69707D]" />
            </div>
            <h2 className="text-base font-semibold text-[#1A1C21] mb-1">
              No flows yet
            </h2>
            <p className="text-xs text-[#69707D] mb-4">
              Create your first flow or import one
            </p>
            <div className="flex items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => setShowCreate(true)}
                className="px-4 py-1.5 bg-[#006BB4] hover:bg-[#00538C] text-white text-sm
                  font-medium rounded-[4px] transition-colors"
              >
                Create Flow
              </button>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="flex items-center gap-2 px-4 py-1.5 text-[#343741] hover:bg-[#F5F7FA]
                  text-sm rounded-[4px] transition-colors border border-[#D3DAE6]"
              >
                <WuiIcon type="folderOpen" size={14} />
                Import
              </button>
            </div>
          </div>
        ) : (
          <div className="grid gap-2.5">
            {flows.map((flow) => (
              // Card: a full-cover overlay button handles navigation so the
              // Export/Delete buttons aren't nested inside another button.
              <div
                key={flow.id}
                className="relative bg-white border border-[#D3DAE6] hover:border-[#006BB4]
                  rounded-[4px] px-4 py-3.5 transition-colors group shadow-[0_1px_2px_rgba(0,0,0,0.03)]"
              >
                <button
                  type="button"
                  onClick={() => navigate(`/flow/${flow.id}`)}
                  aria-label={`Open flow ${flow.name}`}
                  className="absolute inset-0 z-0 rounded-[4px] cursor-pointer"
                />
                <div className="relative z-10 pointer-events-none flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-semibold text-[#1A1C21] group-hover:text-[#006BB4] transition-colors">
                      {flow.name}
                    </h3>
                    <div className="flex items-center gap-4 mt-1">
                      <span className="text-xs text-[#535966]">
                        {flow.nodes} nodes &middot; {flow.edges} edges
                      </span>
                      <span className="flex items-center gap-1 text-xs text-[#69707D]">
                        <WuiIcon type="clock" size={11} />
                        {new Date(flow.updated_at).toLocaleDateString()}
                      </span>
                      {flow.last_run_at && (
                        <span className="flex items-center gap-1 text-xs text-[#69707D]">
                          <WuiIcon type="play" size={10} />
                          ran {new Date(flow.last_run_at).toLocaleString()}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="pointer-events-auto flex items-center gap-2">
                    <span
                      className={`text-[11px] font-medium px-2 py-0.5 rounded-[4px] ${statusBadgeClass(
                        flow.status,
                      )}`}
                    >
                      {flow.status}
                    </span>
                    <button
                      type="button"
                      onClick={(e) => handleExport(e, flow.id, flow.name)}
                      className="p-1.5 hover:bg-[#F5F7FA] rounded-[4px] transition-colors opacity-0
                        group-hover:opacity-100"
                      title="Export flow"
                    >
                      <WuiIcon type="download" size={14} className="text-[#535966]" />
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setDeleteTarget({ id: flow.id, name: flow.name });
                      }}
                      className="p-1.5 hover:bg-[#FBEAE9] rounded-[4px] transition-colors opacity-0
                        group-hover:opacity-100"
                      title="Delete flow"
                    >
                      <WuiIcon type="trash" size={14} className="text-[#BD271E]" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Delete confirmation modal */}
      {deleteTarget && (
        <div className="fixed inset-0 bg-black/35 flex items-center justify-center z-50">
          <div className="bg-white border border-[#D3DAE6] rounded-[4px] p-6 max-w-sm w-full mx-4 shadow-[0_8px_24px_rgba(0,0,0,0.14)]">
            <div className="flex items-center gap-3 mb-4">
              <div className="w-10 h-10 rounded-full bg-[#FBEAE9] flex items-center justify-center">
                <WuiIcon type="alert" size={20} className="text-[#BD271E]" />
              </div>
              <div>
                <h3 className="text-sm font-semibold text-[#1A1C21]">
                  Delete Flow
                </h3>
                <p className="text-xs text-[#69707D] mt-0.5">
                  This action cannot be undone
                </p>
              </div>
            </div>
            <p className="text-sm text-[#343741] mb-6">
              Are you sure you want to delete{" "}
              <span className="font-semibold text-[#1A1C21]">
                "{deleteTarget.name}"
              </span>
              ?
            </p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="px-4 py-1.5 text-sm text-[#343741] hover:bg-[#F5F7FA] border border-[#D3DAE6] rounded-[4px] transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  deleteFlow(deleteTarget.id);
                  setDeleteTarget(null);
                }}
                className="px-4 py-1.5 text-sm font-medium bg-[#BD271E] hover:bg-[#9E1F18] text-white rounded-[4px] transition-colors"
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
