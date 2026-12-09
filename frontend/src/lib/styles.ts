/** Shared Tailwind CSS class constants for str8-flow OUI/WUI components. */

/** Compact input for config panels and editor UI (text-xs, smaller padding) */
export const inputClass =
  "w-full bg-white border border-[#D3DAE6] rounded-[4px] px-2.5 py-1.5 text-xs text-[#1A1C21] placeholder-[#8A94A6] focus:outline-none focus:border-[#006BB4] focus:ring-1 focus:ring-[#006BB4]/20";

/** Standard input for full-page forms (text-sm, more padding) */
export const formInputClass =
  "w-full bg-white border border-[#D3DAE6] rounded-[4px] px-3 py-2 text-sm text-[#1A1C21] placeholder-[#8A94A6] focus:outline-none focus:border-[#006BB4] focus:ring-1 focus:ring-[#006BB4]/20";

export const selectClass =
  "w-full bg-white border border-[#D3DAE6] rounded-[4px] px-2.5 py-1.5 text-xs text-[#1A1C21] focus:outline-none focus:border-[#006BB4] focus:ring-1 focus:ring-[#006BB4]/20";

/** Compact label for config panels (10px) */
export const labelClass = "text-[11px] font-medium text-[#535966] block mb-1";

/** Standard label for full-page forms (xs) */
export const formLabelClass = "block text-xs font-medium text-[#343741] mb-1.5";

export const textareaClass = `${inputClass} font-mono resize-none`;

export const errorBannerClass =
  "mb-6 bg-[#FBEAE9] border border-[#E8B8B5] rounded-[4px] p-4 flex items-start gap-3";
