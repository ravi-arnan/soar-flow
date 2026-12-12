import { Str8FlowLogo } from "@/components/ui/Str8FlowLogo";
import { WuiIcon, type WuiIconType } from "@/components/ui/WuiIcon";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

interface AuthFormLayoutProps {
  /** Page heading e.g. "Sign in" or "Create account" */
  title: string;
  /** Error message to display (if any) */
  error?: string | null;
  /** Form fields and submit button */
  children: ReactNode;
  /** Submit button props */
  submitLabel: string;
  submitLoadingLabel: string;
  submitIcon: WuiIconType;
  loading: boolean;
  onSubmit: (e: React.FormEvent) => void;
  /** Footer link */
  footerText: string;
  footerLinkText: string;
  footerLinkTo: string;
}

export function AuthFormLayout({
  title,
  error,
  children,
  submitLabel,
  submitLoadingLabel,
  submitIcon,
  loading,
  onSubmit,
  footerText,
  footerLinkText,
  footerLinkTo,
}: AuthFormLayoutProps) {
  return (
    <div className="min-h-screen bg-[#FAFBFD] flex items-center justify-center">
      <div className="w-full max-w-sm mx-4">
        {/* Logo */}
        <div className="flex flex-col items-center justify-center gap-2 mb-6">
          <Str8FlowLogo size="lg" />
          <p className="text-xs text-[#69707D]">
            SOAR Workflow Orchestration Engine
          </p>
        </div>

        {/* Form card */}
        <div className="bg-white border border-[#D3DAE6] rounded-[4px] p-6 shadow-[0_1px_3px_rgba(0,0,0,0.06)]">
          <h2 className="text-base font-semibold text-[#1A1C21] mb-5">
            {title}
          </h2>

          {error && (
            <div className="mb-4 p-3 bg-[#FBEAE9] border border-[#E8B8B5] rounded-[4px] text-xs text-[#BD271E]">
              {error}
            </div>
          )}

          <form onSubmit={onSubmit} className="space-y-4">
            {children}
            <button
              type="submit"
              disabled={loading}
              className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-[#006BB4]
                hover:bg-[#00538C] text-white text-sm font-medium rounded-[4px] transition-colors
                disabled:opacity-60"
            >
              {loading ? (
                <WuiIcon type="refresh" size={16} className="animate-spin" />
              ) : (
                <WuiIcon type={submitIcon} size={16} />
              )}
              {loading ? submitLoadingLabel : submitLabel}
            </button>
          </form>

          <p className="mt-4 text-center text-xs text-[#69707D]">
            {footerText}{" "}
            <Link
              to={footerLinkTo}
              className="text-[#006BB4] hover:underline font-medium"
            >
              {footerLinkText}
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
