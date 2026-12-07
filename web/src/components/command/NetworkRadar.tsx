"use client";

import { useEffect, useMemo, useState } from "react";
import type { IntelEdge, IntelNode } from "@/lib/intel";
import { SEVERITY_META } from "@/lib/format";

const S = 560;
const C = S / 2;
const R_HOST = 118;
const R_EXT = 228;

const R_MAX = C - 6;

/** Pie slice from angle a0 to a1 (radians, clockwise from 3 o'clock). */
function wedge(a0: number, a1: number): string {
  const p = (a: number) => `${C + R_MAX * Math.cos(a)} ${C + R_MAX * Math.sin(a)}`;
  return `M${C} ${C} L${p(a0)} A${R_MAX} ${R_MAX} 0 0 1 ${p(a1)} Z`;
}

// The trail sits behind (anticlockwise of) the leading edge at angle 0 and fades out.
const SWEEP_TRAIL = Array.from({ length: 12 }, (_, i) => ({
  from: -((i + 1) * 0.06),
  to: -(i * 0.06),
  opacity: 0.2 * (1 - i / 12) ** 1.6,
}));

function useReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReduced(mq.matches);
    const on = (e: MediaQueryListEvent) => setReduced(e.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return reduced;
}

interface Props {
  nodes: IntelNode[];
  edges: IntelEdge[];
  selected?: string | null;
  onSelect?: (id: string) => void;
}

interface Placed extends IntelNode {
  x: number;
  y: number;
  a: number;
}

const color = (n: { severity: IntelNode["severity"] }) => (n.severity ? SEVERITY_META[n.severity].fill : "#5D7089");

/**
 * Radar view of the estate: your hosts on the inner ring, the outside
 * indicators they touched on the outer ring, links drawn only where an alert
 * names both ends.  Lateral movement between hosts is drawn as an arrow.
 */
export default function NetworkRadar({ nodes, edges, selected, onSelect }: Props) {
  const [hover, setHover] = useState<string | null>(null);
  const reducedMotion = useReducedMotion();

  const placed = useMemo(() => {
    const hosts = nodes.filter((n) => n.kind === "host").sort((a, b) => a.id.localeCompare(b.id));
    const ext = nodes.filter((n) => n.kind === "external");
    const out = new Map<string, Placed>();
    hosts.forEach((n, i) => {
      const a = (i / Math.max(hosts.length, 1)) * Math.PI * 2 - Math.PI / 2;
      out.set(n.id, { ...n, a, x: C + R_HOST * Math.cos(a), y: C + R_HOST * Math.sin(a) });
    });
    // Each outside indicator sits near the first host that touched it, fanned out.
    const fan = new Map<string, number>();
    for (const n of ext) {
      const owner = edges.find((e) => e.to === n.id)?.from;
      const base = owner ? out.get(owner)?.a ?? 0 : 0;
      const k = fan.get(owner ?? "") ?? 0;
      fan.set(owner ?? "", k + 1);
      const a = base + (k % 2 ? 1 : -1) * Math.ceil(k / 2) * 0.22;
      out.set(n.id, { ...n, a, x: C + R_EXT * Math.cos(a), y: C + R_EXT * Math.sin(a) });
    }
    return out;
  }, [nodes, edges]);

  const focus = hover ?? selected ?? null;
  const linked = useMemo(() => {
    if (!focus) return null;
    const s = new Set([focus]);
    edges.forEach((e) => {
      if (e.from === focus) s.add(e.to);
      if (e.to === focus) s.add(e.from);
    });
    return s;
  }, [focus, edges]);

  return (
    <svg viewBox={`0 0 ${S} ${S}`} className="w-full" role="img" aria-label={`Network map: ${nodes.length} nodes, ${edges.length} links`}>
      <defs>
        <radialGradient id="nr-bg" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#22D3EE" stopOpacity="0.10" />
          <stop offset="70%" stopColor="#22D3EE" stopOpacity="0.02" />
          <stop offset="100%" stopColor="#22D3EE" stopOpacity="0" />
        </radialGradient>
        <marker id="nr-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0 0 10 5 0 10z" fill="#FF4D5E" />
        </marker>
      </defs>

      <circle cx={C} cy={C} r={C - 4} fill="url(#nr-bg)" />
      {[60, R_HOST, 180, R_EXT, C - 6].map((r) => (
        <circle key={r} cx={C} cy={C} r={r} fill="none" stroke="#22D3EE" strokeOpacity={r === R_HOST || r === R_EXT ? 0.22 : 0.08} strokeDasharray={r === R_EXT ? "2 6" : undefined} />
      ))}
      <line x1={C} y1={8} x2={C} y2={S - 8} stroke="#22D3EE" strokeOpacity="0.06" />
      <line x1={8} y1={C} x2={S - 8} y2={C} stroke="#22D3EE" strokeOpacity="0.06" />
      {/* Sweep: a bright leading edge with a fading trail behind it, rotated
          by SVG itself around the radar centre (CSS transform origins on SVG
          resolve against the shape's own box, which made it wander). */}
      <g>
        {SWEEP_TRAIL.map((t, i) => (
          <path key={i} d={wedge(t.from, t.to)} fill="#22D3EE" fillOpacity={t.opacity} />
        ))}
        <line x1={C} y1={C} x2={C + R_MAX} y2={C} stroke="#67E8F9" strokeOpacity="0.75" strokeWidth="1.4" />
        {!reducedMotion && (
          <animateTransform attributeName="transform" type="rotate" from={`0 ${C} ${C}`} to={`360 ${C} ${C}`} dur="5s" repeatCount="indefinite" />
        )}
      </g>
      <circle cx={C} cy={C} r={3} fill="#67E8F9" />
      <text x={C} y={C - 4} textAnchor="middle" className="font-mono" fontSize="11" fill="#22D3EE" letterSpacing="2">WARDVANE</text>
      <text x={C} y={C + 12} textAnchor="middle" className="font-mono" fontSize="9" fill="#5D7089" letterSpacing="1.5">YOUR NETWORK</text>
      <text x={C} y={C - R_EXT - 8} textAnchor="middle" className="font-mono" fontSize="9" fill="#5D7089" letterSpacing="1.5">OUTSIDE</text>

      {edges.map((e) => {
        const a = placed.get(e.from);
        const b = placed.get(e.to);
        if (!a || !b) return null;
        const dim = linked && !(linked.has(e.from) && linked.has(e.to));
        const mx = (a.x + b.x) / 2 + (C - (a.x + b.x) / 2) * 0.25;
        const my = (a.y + b.y) / 2 + (C - (a.y + b.y) / 2) * 0.25;
        const col = e.kind === "lateral" ? "#FF4D5E" : color(e);
        return (
          <path
            key={`${e.from}-${e.to}-${e.kind}`}
            d={`M${a.x} ${a.y} Q${mx} ${my} ${b.x} ${b.y}`}
            fill="none"
            stroke={col}
            strokeOpacity={dim ? 0.08 : e.kind === "network" ? 0.45 : 0.8}
            strokeWidth={e.kind === "lateral" ? 2 : 1.2}
            className={e.kind === "contact" ? "hud-flow" : undefined}
            markerEnd={e.kind === "lateral" ? "url(#nr-arrow)" : undefined}
          />
        );
      })}

      {[...placed.values()].map((n) => {
        const dim = linked && !linked.has(n.id);
        const col = color(n);
        const big = n.kind === "host";
        // Labels sit just outside each node, pointing away from the centre.
        const off = n.kind === "host" ? 16 : 12;
        const lx = n.x + off * Math.cos(n.a);
        const ly = n.y + off * Math.sin(n.a) + 3.5;
        const anchor = Math.cos(n.a) > 0.25 ? "start" : Math.cos(n.a) < -0.25 ? "end" : "middle";
        return (
          <g
            key={n.id}
            opacity={dim ? 0.25 : 1}
            className="cursor-pointer"
            onMouseEnter={() => setHover(n.id)}
            onMouseLeave={() => setHover(null)}
            onClick={() => onSelect?.(n.id)}
          >
            {(n.severity === "critical" || n.id === selected) && (
              <circle cx={n.x} cy={n.y} r={6} fill="none" stroke={col} className="hud-pulse" />
            )}
            {big ? (
              <rect x={n.x - 6} y={n.y - 6} width={12} height={12} rx={2} fill="#04070C" stroke={col} strokeWidth={2} transform={`rotate(45 ${n.x} ${n.y})`} />
            ) : (
              <circle cx={n.x} cy={n.y} r={4.5} fill={col} />
            )}
            <text
              x={lx}
              y={ly}
              textAnchor={anchor}
              className="font-mono"
              fontSize={big ? 10.5 : 9.5}
              fill={big ? "#DCE6F2" : "#8FA3BA"}
            >
              {n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label}
            </text>
            <title>{`${n.label} (${n.detail})${n.severity ? `, worst alert: ${n.severity}` : ""}, ${n.jobIds.length} alert(s)`}</title>
          </g>
        );
      })}
    </svg>
  );
}
