import { vaultApi } from "@/api/vault";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { Str8FlowLogo } from "@/components/ui/Str8FlowLogo";
import { generateRandomSecret } from "@/lib/crypto";
import { useAuthStore } from "@/stores/authStore";
import {
  AlertTriangle,
  Copy,
  Dices,
  Eye,
  EyeOff,
  Loader2,
  LogOut,
  Plus,
  Shield,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

export function VaultPage() {
  const navigate = useNavigate();
  const { logout, user } = useAuthStore();

  const [keys, setKeys] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [newKey, setNewKey] = useState("");
  const [newValue, setNewValue] = useState("");
  const [saving, setSaving] = useState(false);
  const [showAddForm, setShowAddForm] = useState(false);
  const [revealedValues, setRevealedValues] = useState<Record<string, string>>(
    {},
  );
  const [visibleKeys, setVisibleKeys] = useState<Set<string>>(new Set());
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadKeys = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await vaultApi.list();
      setKeys(res.keys);
    } catch (e) {
      console.error("Failed to load vault keys", e);
      setError("Failed to load credentials");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadKeys();
  }, [loadKeys]);

  const handleStore = async () => {
    if (!newKey.trim() || !newValue.trim()) {
      setError("Key and value are required");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await vaultApi.store(newKey.trim(), newValue.trim());
      setNewKey("");
      setNewValue("");
      setShowAddForm(false);
      await loadKeys();
    } catch (e) {
      console.error("Failed to store credential", e);
      setError("Failed to store credential");
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (key: string) => {
    setSaving(true);
    setError(null);
    try {
      await vaultApi.delete(key);
      setRevealedValues((prev) => {
        const n = { ...prev };
        delete n[key];
        return n;
      });
      setVisibleKeys((prev) => {
        const n = new Set(prev);
        n.delete(key);
        return n;
      });
      setDeleteTarget(null);
      await loadKeys();
    } catch (e) {
      console.error("Failed to delete credential", e);
      setError("Failed to delete credential");
    } finally {
      setSaving(false);
    }
  };

  const toggleReveal = async (key: string) => {
    if (visibleKeys.has(key)) {
      setVisibleKeys((prev) => {
        const n = new Set(prev);
        n.delete(key);
        return n;
      });
      return;
    }
    try {
      const res = await vaultApi.get(key);
      setRevealedValues((prev) => ({ ...prev, [key]: res.value }));
      setVisibleKeys((prev) => new Set(prev).add(key));
    } catch (e) {
      console.error("Failed to retrieve credential", e);
      setError("Failed to retrieve credential");
    }
  };

  const copyToClipboard = async (key: string) => {
    try {
      let value = revealedValues[key];
      if (!value) {
        const res = await vaultApi.get(key);
        value = res.value;
      }
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    } catch (e) {
      console.error("Failed to copy", e);
      setError("Failed to copy to clipboard");
    }
  };

  return (
    <div className="min-h-screen bg-[#FAFBFD]">
      {/* Top bar (matches Str8Header) */}
      <header className="h-12 bg-white border-b border-[#D3DAE6] sticky top-0 z-40">
        <div className="max-w-6xl mx-auto h-full px-6 flex items-center justify-between">
          <Str8FlowLogo size="sm" subtitle="Credential Vault" />
          <div className="flex items-center gap-2">
            {user && (
              <span className="text-xs text-[#69707D] mr-1 hidden sm:inline">
                {user.email}
              </span>
            )}
            <button
              type="button"
              onClick={() => navigate("/")}
              className="px-3 py-1.5 text-[#343741] hover:bg-[#F5F7FA] text-xs font-medium rounded-[4px] transition-colors border border-[#D3DAE6] bg-white"
              title="Back to flows"
            >
              Back to Flows
            </button>
            <button
              type="button"
              onClick={logout}
              className="p-1.5 text-[#535966] hover:text-[#BD271E] hover:bg-[#F5F7FA] rounded-[4px] transition-colors"
              title="Sign out"
            >
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </header>

      {/* Content */}
      <div className="max-w-6xl mx-auto px-6 py-6">
        {/* Header */}
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-[4px] bg-[#EBF5FB] border border-[#B7D7EE] flex items-center justify-center">
              <Shield size={18} className="text-[#006BB4]" />
            </div>
            <div>
              <h2 className="text-lg font-semibold text-[#1A1C21]">
                Credential Vault
              </h2>
              <p className="text-xs text-[#69707D] mt-0.5">
                Securely store and manage API keys and secrets (AES-256-GCM
                encrypted)
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setShowAddForm(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 bg-[#006BB4] hover:bg-[#00538C]
              text-white text-xs font-medium rounded-[4px] transition-colors"
          >
            <Plus size={14} />
            Add Secret
          </button>
        </div>

        {/* Error banner */}
        {error && (
          <div className="mb-6 bg-[#FBEAE9] border border-[#E8B8B5] rounded-[4px] p-4 flex items-start gap-3">
            <AlertTriangle
              size={16}
              className="text-[#BD271E] mt-0.5 flex-shrink-0"
            />
            <div>
              <p className="text-sm text-[#BD271E]">{error}</p>
            </div>
          </div>
        )}

        {/* Add credential form */}
        {showAddForm && (
          <div className="mb-6 bg-white border border-[#D3DAE6] rounded-[4px] p-6 shadow-[0_1px_3px_rgba(0,0,0,0.04)]">
            <h3 className="text-sm font-semibold text-[#1A1C21] mb-4">
              Add New Credential
            </h3>
            <div className="space-y-4">
              <div>
                <label
                  htmlFor="vault-key"
                  className="block text-xs font-medium text-[#343741] mb-1.5"
                >
                  Key Name
                </label>
                <input
                  id="vault-key"
                  type="text"
                  value={newKey}
                  onChange={(e) => setNewKey(e.target.value)}
                  onKeyDown={(e) =>
                    e.key === "Enter" && !e.shiftKey && handleStore()
                  }
                  placeholder="e.g., openai_api_key"
                  className="w-full bg-white border border-[#D3DAE6] rounded-[4px] px-3 py-2
                    text-sm text-[#1A1C21] placeholder-[#8A94A6] focus:outline-none
                    focus:border-[#006BB4]"
                />
              </div>
              <div>
                <label
                  htmlFor="vault-value"
                  className="block text-xs font-medium text-[#343741] mb-1.5"
                >
                  Secret Value
                </label>
                <textarea
                  id="vault-value"
                  value={newValue}
                  onChange={(e) => setNewValue(e.target.value)}
                  placeholder="Your API key or secret..."
                  className="w-full bg-white border border-[#D3DAE6] rounded-[4px] px-3 py-2
                    text-sm text-[#1A1C21] placeholder-[#8A94A6] focus:outline-none
                    focus:border-[#006BB4] font-mono resize-none"
                  rows={3}
                />
                <button
                  type="button"
                  onClick={() => setNewValue(generateRandomSecret())}
                  className="mt-2 flex items-center gap-1.5 px-3 py-1.5 bg-[#F5F7FA] hover:bg-[#E9EDF3]
                    text-[#343741] text-xs rounded-[4px] transition-colors border border-[#D3DAE6]"
                  title="Generate random 256-bit secret"
                >
                  <Dices size={14} />
                  Generate Random Secret
                </button>
              </div>
              <div className="flex gap-2 justify-end">
                <button
                  type="button"
                  onClick={() => {
                    setShowAddForm(false);
                    setNewKey("");
                    setNewValue("");
                    setError(null);
                  }}
                  className="px-4 py-1.5 text-[#343741] hover:bg-[#F5F7FA] border border-[#D3DAE6] text-sm
                    rounded-[4px] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleStore}
                  disabled={saving || !newKey.trim() || !newValue.trim()}
                  className="flex items-center gap-2 px-4 py-1.5 bg-[#006BB4] hover:bg-[#00538C]
                    disabled:opacity-50 disabled:cursor-not-allowed text-white text-sm font-medium
                    rounded-[4px] transition-colors"
                >
                  {saving && <Loader2 size={14} className="animate-spin" />}
                  Save
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Credentials list */}
        {loading ? (
          <div className="text-center text-[#69707D] py-20">
            <Loader2 size={24} className="animate-spin mx-auto mb-3" />
            <p>Loading credentials...</p>
          </div>
        ) : keys.length === 0 ? (
          <div className="text-center py-16 bg-white border border-[#D3DAE6] rounded-[4px]">
            <div className="w-12 h-12 rounded-full bg-[#F5F7FA] border border-[#E9EDF3] flex items-center justify-center mx-auto mb-3">
              <Shield size={20} className="text-[#69707D]" />
            </div>
            <h3 className="text-base font-semibold text-[#1A1C21] mb-1">
              No secrets yet
            </h3>
            <p className="text-xs text-[#69707D] mb-4">
              Add your first API key or secret
            </p>
            <button
              type="button"
              onClick={() => setShowAddForm(true)}
              className="inline-flex items-center gap-2 px-4 py-1.5 bg-[#006BB4] hover:bg-[#00538C]
                text-white text-sm font-medium rounded-[4px] transition-colors"
            >
              <Plus size={14} />
              Add Secret
            </button>
          </div>
        ) : (
          <div className="space-y-2.5">
            {keys.map((key) => {
              const isVisible = visibleKeys.has(key);
              const value = revealedValues[key];
              const isCopied = copiedKey === key;

              return (
                <div
                  key={key}
                  className="bg-white border border-[#D3DAE6] hover:border-[#006BB4]
                    rounded-[4px] p-4 transition-colors group shadow-[0_1px_2px_rgba(0,0,0,0.03)]"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex-1 min-w-0">
                      <h4 className="text-sm font-semibold text-[#1A1C21] break-all">
                        {key}
                      </h4>
                      <div className="mt-2">
                        {isVisible && value ? (
                          <code
                            className="text-xs bg-[#F5F7FA] border border-[#E9EDF3] text-[#1A1C21] px-2.5 py-1 rounded-[4px]
                            block break-all max-w-lg overflow-x-auto font-mono"
                          >
                            {value}
                          </code>
                        ) : (
                          <code
                            className="text-xs bg-[#F5F7FA] border border-[#E9EDF3] text-[#69707D] px-2.5 py-1 rounded-[4px]
                            block font-mono"
                          >
                            ••••••••••••••••
                          </code>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 ml-4 flex-shrink-0">
                      <button
                        type="button"
                        onClick={() => toggleReveal(key)}
                        className="p-2 text-[#535966] hover:text-[#006BB4] hover:bg-[#F5F7FA]
                          rounded-[4px] transition-colors opacity-0 group-hover:opacity-100"
                        title={isVisible ? "Hide" : "Reveal"}
                      >
                        {isVisible ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                      <button
                        type="button"
                        onClick={() => copyToClipboard(key)}
                        className="p-2 text-[#535966] hover:text-[#006BB4] hover:bg-[#F5F7FA]
                          rounded-[4px] transition-colors opacity-0 group-hover:opacity-100"
                        title="Copy to clipboard"
                      >
                        <Copy
                          size={16}
                          className={
                            isCopied ? "text-[#017D73]" : "text-[#535966]"
                          }
                        />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(key)}
                        className="p-2 text-[#535966] hover:text-[#BD271E] hover:bg-[#FBEAE9]
                          rounded-[4px] transition-colors opacity-0 group-hover:opacity-100"
                        title="Delete"
                      >
                        <Trash2 size={16} />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <ConfirmDialog
        open={!!deleteTarget}
        title="Delete Credential"
        confirmLabel="Delete"
        loading={saving}
        variant="danger"
        onConfirm={() => deleteTarget && handleDelete(deleteTarget)}
        onCancel={() => setDeleteTarget(null)}
      >
        Are you sure you want to delete{" "}
        <span className="font-semibold text-[#1A1C21]">"{deleteTarget}"</span>?
      </ConfirmDialog>
    </div>
  );
}
