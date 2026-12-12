import { vaultApi } from "@/api/vault";
import { WuiIcon } from "@/components/ui/WuiIcon";
import { useVaultKeys } from "@/hooks/useVaultKeys";
import { generateRandomSecret } from "@/lib/crypto";
import { inputClass as baseInputClass } from "@/lib/styles";
import { useEffect, useState } from "react";

interface VaultCredentialFieldProps {
  /** Current value - either "vault:key-name" or a raw string */
  value: string;
  /** Called with "vault:key-name" or raw string */
  onChange: (value: string) => void;
  /** Placeholder for manual input */
  placeholder?: string;
  /** Label hint for the vault key (e.g. "openai-api-key") */
  suggestedKeyName?: string;
}

type Mode = "vault" | "manual";

export function VaultCredentialField({
  value,
  onChange,
  placeholder = "Enter value or select from Vault",
  suggestedKeyName = "",
}: VaultCredentialFieldProps) {
  const isVaultRef = value.startsWith("vault:");
  const [mode, setMode] = useState<Mode>(isVaultRef ? "vault" : "manual");
  const {
    keys: vaultKeys,
    loading,
    refetch: fetchKeys,
  } = useVaultKeys({
    fetchOnMount: false,
  });
  const [showDropdown, setShowDropdown] = useState(false);
  const [showValue, setShowValue] = useState(false);
  const [showNewForm, setShowNewForm] = useState(false);
  const [newKeyName, setNewKeyName] = useState(suggestedKeyName);
  const [newKeyValue, setNewKeyValue] = useState("");
  const [saving, setSaving] = useState(false);

  const selectedKey = isVaultRef ? value.slice(6) : "";

  useEffect(() => {
    if (mode === "vault") {
      fetchKeys();
    }
  }, [mode, fetchKeys]);

  const selectVaultKey = (key: string) => {
    onChange(`vault:${key}`);
    setShowDropdown(false);
  };

  const saveNewKey = async () => {
    if (!newKeyName.trim() || !newKeyValue.trim()) return;
    setSaving(true);
    try {
      await vaultApi.store(newKeyName.trim(), newKeyValue.trim());
      await fetchKeys();
      onChange(`vault:${newKeyName.trim()}`);
      setNewKeyName("");
      setNewKeyValue("");
      setShowNewForm(false);
    } catch {
      // Error handled silently - user sees the key didn't appear
    } finally {
      setSaving(false);
    }
  };

  const switchToManual = () => {
    setMode("manual");
    if (isVaultRef) onChange("");
    setShowDropdown(false);
  };

  const switchToVault = () => {
    setMode("vault");
    setShowDropdown(true);
  };

  const inputClass = `${baseInputClass} font-mono transition-colors`;

  return (
    <div className="space-y-1.5">
      {/* Mode toggle */}
      <div className="flex items-center gap-1">
        <button
          type="button"
          onClick={switchToVault}
          className={`flex items-center gap-1 px-2 py-0.5 rounded-[4px] text-[10px] font-medium transition-colors ${
            mode === "vault"
              ? "bg-[#FFF7E6] text-[#935E00] border border-[#F4D58D]"
              : "text-[#69707D] hover:text-[#1A1C21] border border-transparent"
          }`}
        >
          <WuiIcon type="lock" size={10} />
          Vault
        </button>
        <button
          type="button"
          onClick={switchToManual}
          className={`flex items-center gap-1 px-2 py-0.5 rounded-[4px] text-[10px] font-medium transition-colors ${
            mode === "manual"
              ? "bg-[#EBF5FB] text-[#006BB4] border border-[#B7D7EE]"
              : "text-[#69707D] hover:text-[#1A1C21] border border-transparent"
          }`}
        >
          Manual
        </button>
      </div>

      {mode === "vault" ? (
        <div className="relative">
          {/* Selected vault key display */}
          <button
            type="button"
            onClick={() => setShowDropdown(!showDropdown)}
            className={`${inputClass} flex items-center justify-between cursor-pointer text-left`}
          >
            <span
              className={
                selectedKey ? "text-[#935E00] font-medium" : "text-[#8A94A6]"
              }
            >
              {selectedKey ? (
                <span className="flex items-center gap-1.5">
                  <WuiIcon type="lock" size={10} />
                  {selectedKey}
                </span>
              ) : (
                "Select credential..."
              )}
            </span>
            {loading ? (
              <WuiIcon type="refresh" size={12} className="text-[#69707D] animate-spin" />
            ) : (
              <WuiIcon type="arrowDown" size={12} className="text-[#69707D]" />
            )}
          </button>

          {/* Dropdown */}
          {showDropdown && (
            <div className="absolute z-50 mt-1 w-full bg-white border border-[#D3DAE6] rounded-[4px] shadow-[0_4px_16px_rgba(0,0,0,0.12)] max-h-48 overflow-y-auto">
              {vaultKeys.length === 0 && !loading && (
                <div className="px-3 py-2 text-[10px] text-[#69707D] italic">
                  No credentials stored yet
                </div>
              )}
              {vaultKeys.map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => selectVaultKey(key)}
                  className="w-full px-3 py-1.5 text-left text-xs text-[#1A1C21] hover:bg-[#F5F7FA]
                    flex items-center gap-2 transition-colors"
                >
                  <WuiIcon type="lock" size={10} className="text-[#935E00] shrink-0" />
                  <span className="truncate font-mono">{key}</span>
                  {selectedKey === key && (
                    <WuiIcon
                      type="check"
                      size={10}
                      className="text-[#017D73] ml-auto shrink-0"
                    />
                  )}
                </button>
              ))}

              {/* Create new credential */}
              <div className="border-t border-[#E9EDF3]">
                {!showNewForm ? (
                  <button
                    type="button"
                    onClick={() => setShowNewForm(true)}
                    className="w-full px-3 py-1.5 text-left text-xs text-[#006BB4] hover:bg-[#F5F7FA]
                      flex items-center gap-2 transition-colors font-medium"
                  >
                    <WuiIcon type="plus" size={10} />
                    <span>New credential</span>
                  </button>
                ) : (
                  <div className="p-2 space-y-1.5 bg-[#FAFBFD]">
                    <input
                      type="text"
                      value={newKeyName}
                      onChange={(e) => setNewKeyName(e.target.value)}
                      placeholder="Key name (e.g. openai-api-key)"
                      className="w-full bg-white border border-[#D3DAE6] rounded-[4px] px-2 py-1
                        text-[11px] text-[#1A1C21] font-mono focus:outline-none focus:border-[#006BB4]"
                    />
                    <div className="flex gap-1">
                      <input
                        type="password"
                        value={newKeyValue}
                        onChange={(e) => setNewKeyValue(e.target.value)}
                        placeholder="Secret value"
                        className="flex-1 bg-white border border-[#D3DAE6] rounded-[4px] px-2 py-1
                          text-[11px] text-[#1A1C21] font-mono focus:outline-none focus:border-[#006BB4]"
                      />
                      <button
                        type="button"
                        onClick={() => setNewKeyValue(generateRandomSecret())}
                        className="px-2 py-1 bg-white hover:bg-[#F5F7FA] text-[#343741] border border-[#D3DAE6]
                          text-[10px] rounded-[4px] transition-colors flex items-center gap-1 shrink-0"
                        title="Generate random 256-bit secret"
                      >
                        <WuiIcon type="bolt" size={10} />
                        Generate
                      </button>
                    </div>
                    <div className="flex gap-1">
                      <button
                        type="button"
                        onClick={saveNewKey}
                        disabled={
                          saving || !newKeyName.trim() || !newKeyValue.trim()
                        }
                        className="flex-1 px-2 py-1 bg-[#006BB4] hover:bg-[#00538C] text-white text-[10px]
                          font-medium rounded-[4px] transition-colors disabled:opacity-40 flex items-center justify-center gap-1"
                      >
                        {saving ? (
                          <WuiIcon type="refresh" size={10} className="animate-spin" />
                        ) : (
                          <WuiIcon type="plus" size={10} />
                        )}
                        Save
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setShowNewForm(false);
                          setNewKeyName("");
                          setNewKeyValue("");
                        }}
                        className="px-2 py-1 text-[#535966] hover:text-[#1A1C21] text-[10px] transition-colors"
                      >
                        Cancel
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      ) : (
        /* Manual input */
        <div className="relative">
          <input
            type={showValue ? "text" : "password"}
            value={isVaultRef ? "" : value}
            onChange={(e) => onChange(e.target.value)}
            placeholder={placeholder}
            className={inputClass}
          />
          <button
            type="button"
            onClick={() => setShowValue(!showValue)}
            className="absolute right-2 top-1/2 -translate-y-1/2 text-[#69707D] hover:text-[#1A1C21] transition-colors"
          >
            {showValue ? <WuiIcon type="eyeClosed" size={12} /> : <WuiIcon type="eye" size={12} />}
          </button>
        </div>
      )}

      {/* Hint */}
      {mode === "vault" && (
        <div className="text-[9px] text-[#69707D]">
          Credentials are encrypted with AES-256-GCM. Resolved at execution
          time.
        </div>
      )}
    </div>
  );
}
