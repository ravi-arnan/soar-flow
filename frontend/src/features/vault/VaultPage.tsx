import { vaultApi } from "@/api/vault";
import { ConfirmDialog } from "@/components/ui/ConfirmDialog";
import { Str8FlowLogo } from "@/components/ui/Str8FlowLogo";
import { WuiIcon } from "@/components/ui/WuiIcon";
import { generateRandomSecret } from "@/lib/crypto";
import { useAuthStore } from "@/stores/authStore";
import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

function WazuhSecurityIcon({ size = 28 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        fill="#1A1C21"
        d="M14,32 L13.64,31.86 C5.40770859,28.7577886 -0.0306724145,20.8673517 -8.8823263e-16,12.07 L-8.8823263e-16,5.44 L14,0.06 L28,5.44 L28,12.07 C28.0264911,20.8636969 22.5888536,28.7490686 14.36,31.85 L14,32 Z M2,6.82 L2,12.07 C1.97860307,19.8933432 6.73516378,26.9370168 14,29.84 C21.2648362,26.9370168 26.0213969,19.8933432 26,12.07 L26,6.82 L14,2.2 L2,6.82 Z"
      />
      <rect width="2" height="5.17" x="9" y="17.83" fill="#006BB4" />
      <path
        fill="#006BB4"
        d="M11,10.18 L11,7 L9,7 L9,10.18 C7.62245331,10.6670363 6.79612791,12.0756662 7.04320432,13.5157331 C7.29028073,14.9557999 8.5388911,16.0084271 10,16.0084271 C11.4611089,16.0084271 12.7097193,14.9557999 12.9567957,13.5157331 C13.2038721,12.0756662 12.3775467,10.6670363 11,10.18 Z M10,14 C9.44771525,14 9,13.5522847 9,13 C9,12.4477153 9.44771525,12 10,12 C10.5522847,12 11,12.4477153 11,13 C11,13.5522847 10.5522847,14 10,14 Z"
      />
      <rect width="2" height="5.17" x="17" y="7" fill="#006BB4" />
      <path
        fill="#006BB4"
        d="M21,17 C21.0042865,15.4732917 19.8613086,14.1868612 18.3447053,14.0114451 C16.8281019,13.836029 15.4216438,14.827582 15.0773096,16.314959 C14.7329755,17.8023361 15.5606021,19.3110892 17,19.82 L17,23 L19,23 L19,19.82 C20.1957287,19.3972517 20.9964356,18.2682549 21,17 Z M18,18 C17.4477153,18 17,17.5522847 17,17 C17,16.4477153 17.4477153,16 18,16 C18.5522847,16 19,16.4477153 19,17 C19,17.5522847 18.5522847,18 18,18 Z"
      />
    </svg>
  );
}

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
              <WuiIcon type="exit" size={15} />
            </button>
          </div>
        </div>
      </header>

      {/* Content */}
      <div className="max-w-6xl mx-auto px-6 py-6">
        {/* Header */}
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <WazuhSecurityIcon size={28} />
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
            <WuiIcon type="plus" size={14} />
            Add Secret
          </button>
        </div>

        {/* Error banner */}
        {error && (
          <div className="mb-6 bg-[#FBEAE9] border border-[#E8B8B5] rounded-[4px] p-4 flex items-start gap-3">
            <WuiIcon
              type="alert"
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
                  <WuiIcon type="bolt" size={14} />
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
                  {saving && <WuiIcon type="refresh" size={14} className="animate-spin" />}
                  Save
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Credentials list */}
        {loading ? (
          <div className="text-center text-[#69707D] py-20">
            <WuiIcon type="refresh" size={24} className="animate-spin mx-auto mb-3" />
            <p>Loading credentials...</p>
          </div>
        ) : keys.length === 0 ? (
          <div className="text-center py-16 bg-white border border-[#D3DAE6] rounded-[4px]">
            <div className="flex justify-center mb-3">
              <WazuhSecurityIcon size={32} />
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
              <WuiIcon type="plus" size={14} />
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
                        {isVisible ? <WuiIcon type="eyeClosed" size={16} /> : <WuiIcon type="eye" size={16} />}
                      </button>
                      <button
                        type="button"
                        onClick={() => copyToClipboard(key)}
                        className="p-2 text-[#535966] hover:text-[#006BB4] hover:bg-[#F5F7FA]
                          rounded-[4px] transition-colors opacity-0 group-hover:opacity-100"
                        title="Copy to clipboard"
                      >
                        <WuiIcon
                          type="copy"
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
                        <WuiIcon type="trash" size={16} />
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
