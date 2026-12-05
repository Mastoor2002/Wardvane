// Maps each evidence citation onto the raw telemetry so the UI can show
// exactly where the model's evidence lives — the same rule the backend
// verifier applies (verbatim substring, or "field: value" on that field).
import type { EvidenceCitation } from "./types";

export interface TelemetryRow {
  path: string;
  value: string;
  marks: Mark[];
}

export interface Mark {
  start: number;
  end: number;
  cites: number[]; // 1-based citation numbers
}

function display(v: unknown): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "string") return v;
  return String(v);
}

export function flatten(obj: unknown, prefix = ""): { path: string; value: string }[] {
  if (Array.isArray(obj)) {
    if (obj.every((x) => x === null || typeof x !== "object")) {
      return [{ path: prefix, value: obj.map(display).join(", ") }];
    }
    return obj.flatMap((item, i) => flatten(item, `${prefix}[${i}]`));
  }
  if (obj && typeof obj === "object") {
    return Object.entries(obj as Record<string, unknown>).flatMap(([k, v]) =>
      flatten(v, prefix ? `${prefix}.${k}` : k),
    );
  }
  return [{ path: prefix, value: display(obj) }];
}

const KEY_VALUE = /^\s*"?([A-Za-z0-9_.\-[\]]+)"?\s*[:=]\s*(.+?)\s*,?\s*$/;

function stripQuotes(s: string): string {
  return s.length >= 2 && s[0] === s[s.length - 1] && (s[0] === '"' || s[0] === "'") ? s.slice(1, -1) : s;
}

function fieldMatches(path: string, key: string): boolean {
  return path === key || path.endsWith(`.${key}`) || path.replace(/\[\d+\]/g, "") === key;
}

export function mapEvidence(raw: unknown, citations: EvidenceCitation[]) {
  const rows: TelemetryRow[] = flatten(raw).map((r) => ({ ...r, marks: [] }));
  const located: boolean[] = [];

  citations.forEach((c, idx) => {
    const n = idx + 1;
    const artifact = c.artifact.trim();
    let hits: { row: TelemetryRow; start: number; end: number }[] = [];

    const find = (needle: string, filter?: (r: TelemetryRow) => boolean) =>
      rows
        .filter((r) => (filter ? filter(r) : true))
        .flatMap((row) => {
          const out: { row: TelemetryRow; start: number; end: number }[] = [];
          if (!needle) return out;
          let at = row.value.indexOf(needle);
          while (at !== -1) {
            out.push({ row, start: at, end: at + needle.length });
            at = row.value.indexOf(needle, at + needle.length);
          }
          return out;
        });

    // Prefer the field the model named; fall back to anywhere in the alert.
    hits = find(artifact, (r) => fieldMatches(r.path, c.field_path));
    if (!hits.length) hits = find(artifact);
    if (!hits.length) {
      const m = KEY_VALUE.exec(artifact);
      if (m) hits = find(stripQuotes(m[2].trim()), (r) => fieldMatches(r.path, m[1]));
    }

    located.push(hits.length > 0);
    for (const h of hits) {
      const existing = h.row.marks.find((mk) => mk.start === h.start && mk.end === h.end);
      if (existing) existing.cites.push(n);
      else h.row.marks.push({ start: h.start, end: h.end, cites: [n] });
    }
  });

  for (const r of rows) {
    // Drop marks fully inside a larger mark so highlights never nest.
    r.marks.sort((a, b) => a.start - b.start || b.end - a.end);
    const kept: Mark[] = [];
    for (const mk of r.marks) {
      const outer = kept.find((k) => mk.start >= k.start && mk.end <= k.end);
      if (outer) outer.cites = Array.from(new Set([...outer.cites, ...mk.cites])).sort((a, b) => a - b);
      else if (!kept.some((k) => mk.start < k.end && mk.end > k.start)) kept.push(mk);
    }
    r.marks = kept;
  }
  return { rows, located };
}
