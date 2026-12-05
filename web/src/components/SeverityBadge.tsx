import { SEVERITY_META, severityOf } from "@/lib/format";

/** Severity as a colored square plus the word — color is never the only cue. */
export default function SeverityBadge({ severity, size = "sm" }: { severity?: string | null; size?: "sm" | "lg" }) {
  const sev = severityOf(severity);
  if (!sev) return <span className="text-xs text-ink-faint">Not rated</span>;
  const meta = SEVERITY_META[sev];
  return (
    <span className={`inline-flex items-center gap-1.5 font-semibold ${meta.text} ${size === "lg" ? "text-sm" : "text-xs"}`}>
      <span className={`inline-block ${size === "lg" ? "h-2.5 w-2.5" : "h-2 w-2"} rounded-[2px] ${meta.bar}`} aria-hidden />
      {meta.label}
    </span>
  );
}
