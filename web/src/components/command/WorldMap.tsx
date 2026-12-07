"use client";

import { useMemo } from "react";
import { geoCentroid, geoGraticule10, geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { Feature, FeatureCollection, Geometry } from "geojson";
import world from "world-atlas/countries-110m.json";
import { countryName, type IntelNode } from "@/lib/intel";
import { SEVERITY_META } from "@/lib/format";

const W = 760;
const H = 390;

type Country = Feature<Geometry, { name: string }>;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const COUNTRIES = (feature(world as any, (world as any).objects.countries) as unknown as FeatureCollection<Geometry, { name: string }>).features as Country[];

interface Props {
  located: IntelNode[];
  unlocated: IntelNode[];
  selected?: string | null;
  onSelect?: (id: string) => void;
}

/** Outside IPs placed by the country threat intel reports for them. */
export default function WorldMap({ located, unlocated, selected, onSelect }: Props) {
  const { path, graticule, byName, projection } = useMemo(() => {
    const projection = geoNaturalEarth1().fitExtent([[6, 6], [W - 6, H - 6]], { type: "Sphere" });
    const path = geoPath(projection);
    const byName = new Map(COUNTRIES.map((c) => [c.properties.name, c]));
    return { path, graticule: path(geoGraticule10()) ?? "", byName, projection };
  }, []);

  const hits = useMemo(() => {
    const out = new Map<string, { country: Country; nodes: IntelNode[] }>();
    for (const n of located) {
      const c = n.country ? byName.get(countryName(n.country)) : undefined;
      if (!c) continue;
      const entry = out.get(c.properties.name) ?? { country: c, nodes: [] };
      entry.nodes.push(n);
      out.set(c.properties.name, entry);
    }
    return [...out.values()];
  }, [located, byName]);

  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={`World map: ${hits.length} countries with located indicators`}>
        <defs>
          <radialGradient id="wm-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#22D3EE" stopOpacity="0.10" />
            <stop offset="100%" stopColor="#22D3EE" stopOpacity="0" />
          </radialGradient>
        </defs>
        <path d={path({ type: "Sphere" }) ?? ""} fill="url(#wm-glow)" stroke="#1B2A3D" />
        <path d={graticule} fill="none" stroke="#22D3EE" strokeOpacity="0.07" strokeWidth="0.6" />
        {COUNTRIES.map((c) => {
          const hit = hits.find((h) => h.country === c);
          const sev = hit?.nodes.map((n) => n.severity).find(Boolean);
          return (
            <path
              key={c.properties.name}
              d={path(c) ?? ""}
              fill={hit ? (sev ? SEVERITY_META[sev].fill : "#22D3EE") : "#0D1726"}
              fillOpacity={hit ? 0.35 : 1}
              stroke={hit ? "#67E8F9" : "#1E3A4C"}
              strokeWidth={hit ? 0.9 : 0.5}
            >
              <title>{c.properties.name}</title>
            </path>
          );
        })}
        {hits.map(({ country, nodes }) => {
          const [x, y] = projection(geoCentroid(country)) ?? [0, 0];
          const sev = nodes.map((n) => n.severity).find(Boolean);
          const color = sev ? SEVERITY_META[sev].fill : "#22D3EE";
          const active = nodes.some((n) => n.id === selected);
          return (
            <g key={country.properties.name} className="cursor-pointer" onClick={() => onSelect?.(nodes[0].id)}>
              <circle cx={x} cy={y} r={4} fill="none" stroke={color} className="hud-pulse" />
              <circle cx={x} cy={y} r={active ? 5 : 3.5} fill={color} />
              <text x={x + 8} y={y - 6} className="font-mono" fontSize="10" fill="#DCE6F2">
                {country.properties.name} · {nodes.length}
              </text>
              <title>{nodes.map((n) => n.id).join(", ")}</title>
            </g>
          );
        })}
      </svg>

      {hits.length === 0 && (
        <div className="pointer-events-none absolute inset-0 flex items-end justify-center pb-6">
          <p className="rounded border border-rule bg-paper/80 px-3 py-2 text-center font-mono text-[11px] leading-5 text-ink-soft">
            NO OUTSIDE IP LOCATED
            <br />
            {unlocated.length > 0
              ? `${unlocated.length} outside indicator${unlocated.length === 1 ? "" : "s"} seen; locations come from AbuseIPDB (key not set or lookups offline, or they are domains)`
              : "Outside IPs appear here once threat intel locates them"}
          </p>
        </div>
      )}
    </div>
  );
}
