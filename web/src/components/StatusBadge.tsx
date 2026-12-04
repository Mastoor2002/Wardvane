interface Props {
  status: string;
}

const STATUS_STYLES: Record<string, string> = {
  QUEUED:               "bg-slate-700 text-slate-200",
  PROCESSING:           "bg-blue-900 text-blue-200",
  READY_FOR_ANALYST:    "bg-green-900 text-green-300",
  FAILED_VERIFICATION:  "bg-yellow-900 text-yellow-300",
  FAILED:               "bg-red-900 text-red-300",
  PENDING_VERIFICATION: "bg-orange-900 text-orange-300",
};

export default function StatusBadge({ status }: Props) {
  const style = STATUS_STYLES[status] ?? "bg-slate-700 text-slate-300";
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-semibold ${style}`}>
      {status.replace(/_/g, " ")}
    </span>
  );
}
