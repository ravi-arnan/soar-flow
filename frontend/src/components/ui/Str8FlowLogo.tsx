interface Str8FlowLogoProps {
  size?: "sm" | "md" | "lg";
  subtitle?: string;
}

export function Str8FlowLogo({ size = "sm", subtitle }: Str8FlowLogoProps) {
  const heightClass =
    size === "lg" ? "h-8" : size === "md" ? "h-6" : "h-[22px]";

  return (
    <div className="flex items-center gap-2 select-none">
      <img
        src="/str8-logo-dark.png"
        alt="str8-flow"
        className={`${heightClass} w-auto object-contain`}
      />
      <span className="text-[#8A94A6] font-light text-sm">/</span>
      <span className="text-[13px] font-semibold tracking-tight text-[#1A1C21]">
        {subtitle ?? "str8-flow"}
      </span>
    </div>
  );
}
