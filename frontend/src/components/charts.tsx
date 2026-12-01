/**
 * Chart primitives (hand-built SVG). Follows the validated palette in index.css (--series-1..3,
 * status colours reserved for state): 2px lines, recessive grid, one y-axis, crosshair tooltip,
 * legend for >= 2 series, and a table view toggle on every plot (light-mode contrast relief).
 */
import { useMemo, useRef, useState, type ReactNode } from "react";
import { Table2, LineChart as LineIcon, Gauge } from "lucide-react";
import { cx } from "./ui";

export interface Series { key: string; label: string; color: string; values: number[] }

const niceMax = (v: number) => { if (v <= 4) return 4; const p = 10 ** Math.floor(Math.log10(v)); return Math.ceil(v / p) * p; };

export function TimeChart({ labels, series, height = 200, area = true, formatLabel = (s) => s, empty = "No data yet" }:
  { labels: string[]; series: Series[]; height?: number; area?: boolean; formatLabel?: (s: string) => string; empty?: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const [table, setTable] = useState(false);
  const ref = useRef<SVGSVGElement>(null);
  const W = 640, H = height, PL = 36, PR = 12, PT = 10, PB = 24;
  const max = useMemo(() => niceMax(Math.max(1, ...series.flatMap((s) => s.values))), [series]);
  const n = labels.length;
  const x = (i: number) => PL + (n <= 1 ? 0 : (i * (W - PL - PR)) / (n - 1));
  const y = (v: number) => PT + (1 - v / max) * (H - PT - PB);
  const total = series.reduce((a, s) => a + s.values.reduce((x, y) => x + y, 0), 0);
  const ticks = [0, max / 2, max];
  const every = Math.max(1, Math.ceil(n / 6));

  const legend = series.length >= 2 && (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-muted">
      {series.map((s) => <span key={s.key} className="inline-flex items-center gap-1.5"><span className="inline-block h-0.5 w-3 rounded" style={{ background: s.color }} />{s.label}</span>)}
    </div>
  );

  return (
    <div>
      <div className="flex items-center justify-between gap-2 mb-2 min-h-6">
        {legend || <span />}
        <button onClick={() => setTable(!table)} className="text-[12px] text-muted hover:text-ink inline-flex items-center gap-1" aria-pressed={table}>
          {table ? <LineIcon className="size-3.5" /> : <Table2 className="size-3.5" />}{table ? "Chart" : "Table"}
        </button>
      </div>
      {table ? (
        <div className="max-h-56 overflow-auto text-[13px]">
          <table className="w-full tabular"><thead><tr className="text-left text-muted"><th className="py-1 font-medium">Period</th>{series.map((s) => <th key={s.key} className="py-1 font-medium text-right">{s.label}</th>)}</tr></thead>
            <tbody>{labels.map((l, i) => <tr key={l} className="border-t border-line"><td className="py-1">{formatLabel(l)}</td>{series.map((s) => <td key={s.key} className="py-1 text-right">{s.values[i]}</td>)}</tr>)}</tbody></table>
        </div>
      ) : total === 0 ? (
        <div className="grid place-items-center text-sm text-faint" style={{ height: H }}>{empty}</div>
      ) : (
        <div className="relative">
          <svg ref={ref} viewBox={`0 0 ${W} ${H}`} className="w-full h-auto" role="img" aria-label={series.map((s) => s.label).join(", ")}
            onMouseLeave={() => setHover(null)}
            onMouseMove={(e) => {
              const r = ref.current!.getBoundingClientRect();
              const px = ((e.clientX - r.left) / r.width) * W;
              setHover(Math.max(0, Math.min(n - 1, Math.round(((px - PL) / (W - PL - PR)) * (n - 1)))));
            }}>
            {ticks.map((t) => (
              <g key={t}><line x1={PL} x2={W - PR} y1={y(t)} y2={y(t)} stroke="var(--grid)" strokeWidth={1} />
                <text x={PL - 6} y={y(t)} dy="0.32em" textAnchor="end" fontSize={11} fill="var(--muted)" className="tabular">{Math.round(t)}</text></g>
            ))}
            <line x1={PL} x2={W - PR} y1={y(0)} y2={y(0)} stroke="var(--axis)" strokeWidth={1} />
            {labels.map((l, i) => i % every === 0 && <text key={l} x={x(i)} y={H - 6} fontSize={11} textAnchor="middle" fill="var(--muted)">{formatLabel(l)}</text>)}
            {series.map((s) => {
              const pts = s.values.map((v, i) => `${x(i)},${y(v)}`).join(" ");
              return (
                <g key={s.key}>
                  {area && <polygon points={`${x(0)},${y(0)} ${pts} ${x(n - 1)},${y(0)}`} fill={s.color} opacity={0.1} />}
                  <polyline points={pts} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
                </g>
              );
            })}
            {hover !== null && (
              <g>
                <line x1={x(hover)} x2={x(hover)} y1={PT} y2={y(0)} stroke="var(--axis)" strokeDasharray="3 3" />
                {series.map((s) => <circle key={s.key} cx={x(hover)} cy={y(s.values[hover])} r={4} fill={s.color} stroke="var(--surface)" strokeWidth={2} />)}
              </g>
            )}
          </svg>
          {hover !== null && (
            <div className="pointer-events-none absolute top-1 rounded-lg border border-line bg-surface px-3 py-2 text-[12px] shadow-lg"
              style={{ left: `${(x(hover) / W) * 100}%`, transform: `translateX(${hover > n / 2 ? "-105%" : "5%"})` }}>
              <p className="font-medium mb-1">{formatLabel(labels[hover])}</p>
              {series.map((s) => <p key={s.key} className="flex items-center gap-2 tabular"><span className="inline-block size-2 rounded-full" style={{ background: s.color }} /><span className="text-muted">{s.label}</span><span className="ml-auto font-medium">{s.values[hover]}</span></p>)}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/** Horizontal bar list (magnitude per category, one hue). */
export function BarList({ rows, color = "var(--series-1)", format = (n: number) => String(n) }: { rows: { label: ReactNode; value: number; key: string }[]; color?: string; format?: (n: number) => string }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ul className="space-y-2.5">
      {rows.map((r) => (
        <li key={r.key} className="group" title={`${format(r.value)}`}>
          <div className="flex justify-between text-[13px] mb-1"><span className="text-muted truncate">{r.label}</span><span className="tabular font-medium">{format(r.value)}</span></div>
          <div className="h-2 rounded-full bg-surface-2"><div className="h-2 rounded-full transition-all" style={{ width: `${(r.value / max) * 100}%`, background: color, minWidth: r.value ? 4 : 0 }} /></div>
        </li>
      ))}
    </ul>
  );
}

/** Hero score: a number with a thin ring. Status tone is carried by label + icon, never colour alone. */
export function ScoreRing({ score, label, size = 132 }: { score: number; label: string; size?: number }) {
  const r = 52, c = 2 * Math.PI * r;
  const tone = score >= 80 ? "var(--good)" : score >= 50 ? "var(--warn)" : "var(--critical)";
  const word = score >= 80 ? "Good" : score >= 50 ? "Needs attention" : "At risk";
  return (
    <div className="flex items-center gap-5">
      <svg width={size} height={size} viewBox="0 0 120 120" role="img" aria-label={`${label}: ${score} of 100, ${word}`}>
        <circle cx={60} cy={60} r={r} fill="none" stroke="var(--surface-3)" strokeWidth={8} />
        <circle cx={60} cy={60} r={r} fill="none" stroke={tone} strokeWidth={8} strokeLinecap="round" strokeDasharray={`${(score / 100) * c} ${c}`} transform="rotate(-90 60 60)" style={{ transition: "stroke-dasharray .6s ease" }} />
        <text x={60} y={58} textAnchor="middle" fontSize={32} fontWeight={650} fill="var(--text)" className="tabular">{score}</text>
        <text x={60} y={78} textAnchor="middle" fontSize={11} fill="var(--muted)">/ 100</text>
      </svg>
      <div><p className="text-[13px] text-muted">{label}</p><p className={cx("text-lg font-semibold")} style={{ color: tone }}>{word}</p></div>
    </div>
  );
}

export type Tone = "blue" | "green" | "purple" | "pink" | "orange";
const TILE: Record<Tone, string> = { blue: "bg-tile-blue", green: "bg-tile-green", purple: "bg-tile-purple", pink: "bg-tile-pink", orange: "bg-tile-orange" };

/** KodiDesk-style stat card: solid colored icon tile, label, big number, optional secondary line. */
export function Stat({ label, value, sub, icon: Icon = Gauge, tone = "blue" }: { label: string; value: ReactNode; sub?: ReactNode; icon?: React.ComponentType<{ className?: string }>; tone?: Tone }) {
  return (
    <div className="bg-surface border border-line rounded-2xl p-5 flex items-center gap-4 min-w-0" style={{ boxShadow: "var(--shadow)" }}>
      <div className={`size-12 shrink-0 rounded-xl grid place-items-center text-white ${TILE[tone]}`}><Icon className="size-[22px]" /></div>
      <div className="min-w-0">
        <p className="text-[13px] text-muted truncate">{label}</p>
        <p className="mt-0.5 text-2xl font-bold tabular tracking-tight leading-none">{value}</p>
        {sub && <p className="text-[12px] text-muted mt-1.5 truncate">{sub}</p>}
      </div>
    </div>
  );
}
