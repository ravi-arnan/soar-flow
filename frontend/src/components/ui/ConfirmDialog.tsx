import { WuiIcon } from "@/components/ui/WuiIcon";

interface ConfirmDialogProps {
  /** Whether the dialog is visible */
  open: boolean;
  /** Title shown in the dialog header */
  title: string;
  /** Subtitle under the title */
  subtitle?: string;
  /** Main message body - can include JSX */
  children: React.ReactNode;
  /** Label for the confirm button */
  confirmLabel?: string;
  /** Whether the confirm action is in progress */
  loading?: boolean;
  /** Visual style of confirm button */
  variant?: "danger" | "primary";
  /** Called when confirm button is clicked */
  onConfirm: () => void;
  /** Called when cancel button is clicked or overlay is clicked */
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  subtitle = "This action cannot be undone",
  children,
  confirmLabel = "Confirm",
  loading = false,
  variant = "danger",
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  if (!open) return null;

  const confirmClass =
    variant === "danger"
      ? "bg-[#BD271E] hover:bg-[#9E1F18]"
      : "bg-[#006BB4] hover:bg-[#00538C]";

  return (
    <div className="fixed inset-0 bg-black/35 flex items-center justify-center z-50">
      <div className="bg-white border border-[#D3DAE6] rounded-[4px] p-6 max-w-sm w-full mx-4 shadow-[0_8px_24px_rgba(0,0,0,0.14)]">
        <div className="flex items-center gap-3 mb-4">
          <div className="w-10 h-10 rounded-full bg-[#FBEAE9] flex items-center justify-center">
            <WuiIcon type="alert" size={20} className="text-[#BD271E]" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-[#1A1C21]">{title}</h3>
            {subtitle && (
              <p className="text-xs text-[#69707D] mt-0.5">{subtitle}</p>
            )}
          </div>
        </div>
        <div className="text-sm text-[#343741] mb-6">{children}</div>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            className="px-4 py-1.5 text-sm text-[#343741] hover:bg-[#F5F7FA] border border-[#D3DAE6] rounded-[4px] transition-colors"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={loading}
            className={`flex items-center gap-2 px-4 py-1.5 text-sm font-medium ${confirmClass}
              disabled:opacity-50 disabled:cursor-not-allowed text-white rounded-[4px] transition-colors`}
          >
            {loading && <WuiIcon type="refresh" size={14} className="animate-spin" />}
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
