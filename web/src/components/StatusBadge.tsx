import { STATUS_LABEL } from "@/lib/format";

const TONE: Record<string, string> = {
  READY_FOR_ANALYST: "text-verified",
  FAILED_VERIFICATION: "text-failed",
  FAILED: "text-failed",
};

export default function StatusBadge({ status }: { status: string }) {
  return (
    <span className={`text-xs font-medium ${TONE[status] ?? "text-ink-soft"}`}>
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}
