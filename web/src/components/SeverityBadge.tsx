interface Props {
  severity: string;
}

const SEV_STYLES: Record<string, string> = {
  critical:      "bg-red-600 text-white",
  high:          "bg-orange-500 text-white",
  medium:        "bg-yellow-500 text-black",
  low:           "bg-blue-500 text-white",
  informational: "bg-slate-500 text-slate-100",
};

export default function SeverityBadge({ severity }: Props) {
  const key = severity.toLowerCase();
  const style = SEV_STYLES[key] ?? "bg-slate-600 text-slate-200";
  return (
    <span className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-bold uppercase ${style}`}>
      {severity}
    </span>
  );
}
