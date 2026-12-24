import { useEffect, useMemo, useRef, useState } from "react";
import { type Analysis, get, type GraphData, type GraphNode, message } from "./api";

/* Keys fall from top to bottom: private keys, then what is made from them, then readable data.
   Left to right is time, on the same steps as the timeline. */
const BANDS = [
  ["private", "Private keys"], ["public", "Public values"], ["shared", "Shared secrets"], ["derived", "Group and chain keys"],
  ["message", "Encryption keys"], ["cipher", "Ciphertext"], ["plain", "Decrypted bytes"], ["item", "Messages, files, backups"],
] as const;
const CELL_W = 26, CELL_H = 20, LEFT = 190, PAD = 16;

type Placed = GraphNode & { x: number; y: number };

function layout(data: GraphData, shown: Set<string>, steps: number, skipEmpty: boolean) {
  const cells = new Map<string, GraphNode[]>();
  for (const n of data.nodes) {
    if (!shown.has(n.row)) continue;
    const key = `${n.row}:${n.step}`;
    cells.set(key, [...(cells.get(key) ?? []), n]);
  }
  // Each step is as wide as its fullest band needs, up to four nodes side by side.
  const widths = Array.from({ length: steps }, () => 1);
  for (const [key, list] of cells) {
    const step = Number(key.split(":")[1]);
    widths[step] = Math.max(widths[step], Math.min(4, list.length));
  }
  const starts: number[] = [];
  let right = LEFT;
  for (const w of widths) { starts.push(right); right += w * CELL_W + 14; }
  const placed = new Map<string, Placed>();
  const bands: { id: string; name: string; top: number; height: number }[] = [];
  let top = 26;
  for (const [id, name] of BANDS) {
    if (!shown.has(id) || (skipEmpty && !data.nodes.some((n) => n.row === id))) continue;
    let rows = 1;
    for (let s = 0; s < steps; s++) rows = Math.max(rows, Math.ceil((cells.get(`${id}:${s}`)?.length ?? 0) / 4));
    for (let s = 0; s < steps; s++) {
      (cells.get(`${id}:${s}`) ?? []).forEach((n, i) => placed.set(n.id, {
        ...n, x: starts[s] + (i % 4) * CELL_W + CELL_W / 2, y: top + PAD + Math.floor(i / 4) * CELL_H + CELL_H / 2,
      }));
    }
    const height = rows * CELL_H + PAD * 2;
    bands.push({ id, name, top, height });
    top += height;
  }
  return { placed, bands, width: right + 10, height: top + 6, starts };
}

export function KeyGraph({ runId, steps, analysis, selected, onSelect }: {
  runId: string; steps: number; analysis: Analysis | null; selected: string | null; onSelect: (uid: string) => void;
}) {
  const [data, setData] = useState<GraphData | null>(null);
  const [error, setError] = useState("");
  const [shown, setShown] = useState(() => new Set<string>(BANDS.map(([id]) => id)));
  const [search, setSearch] = useState("");
  const [onlyPath, setOnlyPath] = useState(false);
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const [hover, setHover] = useState<string | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{ x: number; y: number } | null>(null);

  useEffect(() => {
    setData(null); setError("");
    let live = true;
    get<GraphData>(`/api/runs/${runId}/graph`).then((d) => live && setData(d), (e) => live && setError(message(e)));
    return () => { live = false; };
  }, [runId]);

  const path = useMemo(() => {
    const item = analysis?.items.find((i) => i.uid === selected);
    const ids = new Set<string>();
    for (const s of item?.path ?? []) { ids.add(s.node); s.inputs.forEach((i) => ids.add(i)); }
    return ids;
  }, [analysis, selected]);
  const reached = useMemo(() => new Set(analysis?.reached), [analysis]);

  const visible = useMemo(() => {
    if (!data) return null;
    const rows = new Set(shown);
    if (onlyPath) BANDS.forEach(([id]) => rows.add(id));
    const nodes = onlyPath ? data.nodes.filter((n) => path.has(n.id)) : data.nodes;
    return layout({ ...data, nodes }, rows, steps, onlyPath);
  }, [data, shown, steps, onlyPath, path]);

  function fit() {
    if (!visible || !svg.current) return;
    const r = svg.current.getBoundingClientRect();
    const k = Math.min(r.width / visible.width, r.height / visible.height, 1.6);
    setView({ k, x: Math.max(0, (r.width - visible.width * k) / 2), y: Math.max(0, (r.height - visible.height * k) / 2) });
  }
  // Fit when the drawing itself changes, not on every hover.
  useEffect(fit, [visible?.width, visible?.height]);

  function zoom(factor: number, cx?: number, cy?: number) {
    setView((v) => {
      const r = svg.current!.getBoundingClientRect();
      const px = cx ?? r.width / 2, py = cy ?? r.height / 2;
      const k = Math.max(0.2, Math.min(5, v.k * factor));
      return { k, x: px - ((px - v.x) * k) / v.k, y: py - ((py - v.y) * k) / v.k };
    });
  }
  // React adds wheel listeners as passive, so the page would scroll too. Add our own.
  useEffect(() => {
    const el = svg.current;
    if (!el) return;
    const wheel = (e: WheelEvent) => {
      e.preventDefault();
      const r = el.getBoundingClientRect();
      zoom(Math.exp(-e.deltaY * 0.0015), e.clientX - r.left, e.clientY - r.top);
    };
    el.addEventListener("wheel", wheel, { passive: false });
    return () => el.removeEventListener("wheel", wheel);
  }, [visible !== null]);

  function keys(e: React.KeyboardEvent) {
    const pan: Record<string, [number, number]> = { ArrowLeft: [60, 0], ArrowRight: [-60, 0], ArrowUp: [0, 60], ArrowDown: [0, -60] };
    if (pan[e.key]) { e.preventDefault(); const [dx, dy] = pan[e.key]; setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy })); }
    else if (e.key === "+" || e.key === "=") zoom(1.25);
    else if (e.key === "-") zoom(0.8);
    else if (e.key === "0") fit();
  }

  if (error) return <p className="problem" role="alert">{error}</p>;
  if (!data || !visible) return <p className="loading" role="status">Loading the key graph…</p>;

  const words = search.trim().toLowerCase();
  const matches = (n: GraphNode) => !words || n.label.toLowerCase().includes(words) || n.device.toLowerCase().includes(words);
  const lit = (n: string) => path.has(n);
  const info = hover ? visible.placed.get(hover) : null;
  const known = (n: GraphNode) => reached.has(n.id);

  return (
    <div className="graph">
      <div className="graph-tools">
        <label className="find">Find <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="chain key, bob…" /></label>
        <fieldset disabled={onlyPath}>
          <legend className="sr">Show</legend>
          {BANDS.map(([id, name]) => (
            <label key={id}><input type="checkbox" checked={onlyPath || shown.has(id)} onChange={() => setShown((s) => {
              const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n;
            })} /> {name}</label>
          ))}
        </fieldset>
        <label><input type="checkbox" checked={onlyPath} disabled={!path.size} onChange={(e) => setOnlyPath(e.target.checked)} /> Only the attack path</label>
        <div className="zoom">
          <button type="button" onClick={() => zoom(0.8)} aria-label="Zoom out">−</button>
          <button type="button" onClick={() => zoom(1.25)} aria-label="Zoom in">+</button>
          <button type="button" onClick={fit}>Fit</button>
        </div>
      </div>
      {visible.placed.size === 0 && <p className="empty">Nothing to show. Switch on at least one kind of value above.</p>}
      <svg ref={svg} className="canvas" tabIndex={0} role="img" onKeyDown={keys}
        aria-label={`Key graph with ${visible.placed.size} values. Use arrow keys to move, plus and minus to zoom, 0 to fit.`}
        onPointerDown={(e) => { drag.current = { x: e.clientX - view.x, y: e.clientY - view.y }; }}
        onPointerMove={(e) => { if (drag.current && e.buttons) setView((v) => ({ ...v, x: e.clientX - drag.current!.x, y: e.clientY - drag.current!.y })); }}
        onPointerUp={() => { drag.current = null; }} onPointerLeave={() => { drag.current = null; }}>
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          {visible.bands.map((b, i) => (
            <g key={b.id}>
              <rect x="0" y={b.top} width={visible.width} height={b.height} className={`band ${i % 2 ? "odd" : ""}`} />
              <text x="12" y={b.top + b.height / 2 + 5} className="band-name">{b.name}</text>
            </g>
          ))}
          {visible.starts.map((s, n) => n % 5 === 0 && <text key={n} x={s + 8} y="17" className="tick">step {n}</text>)}
          {data.edges.flatMap((e, n) => e.in.map((i, j) => {
            const a = visible.placed.get(i), b = visible.placed.get(e.out);
            if (!a || !b || (e.broken_only && analysis?.disaster !== "broken_x25519")) return null;
            const on = lit(i) && lit(e.out);
            const near = hover === i || hover === e.out;
            const mid = (a.y + b.y) / 2 + (a.y === b.y ? 22 : 0);
            return <path key={`${n}-${j}`} d={`M${a.x} ${a.y}C${a.x} ${mid} ${b.x} ${mid} ${b.x} ${b.y}`}
              className={`edge ${on ? "lit" : ""} ${near ? "near" : ""} ${path.size && !on ? "dim" : ""}`} />;
          }))}
          {[...visible.placed.values()].map((n) => {
            const cls = `node ${known(n) ? (n.captured ? "captured" : "known") : n.unknown ? "unknown" : ""} ${lit(n.id) ? "lit" : ""} ${matches(n) ? (words ? "found" : "") : "dim"}`;
            const isItem = n.row === "item";
            return (
              <g key={n.id} className={cls} transform={`translate(${n.x} ${n.y})`}
                onPointerEnter={() => setHover(n.id)} onPointerLeave={() => setHover(null)}
                onClick={() => isItem && onSelect(n.id.slice(2))}>
                <rect x="-13" y="-10" width="26" height="20" className="hit" />
                {known(n) ? <rect x="-6" y="-6" width="12" height="12" /> : n.unknown ? <path d="M0-8 8 0 0 8-8 0z" /> : <circle r="6" />}
              </g>
            );
          })}
        </g>
      </svg>
      <p className="graph-info" aria-live="polite">
        {info ? <><b>{info.label}</b>: {info.kind}, first seen at step {info.step} on {info.device}. {known(info) ? info.captured ? "Everyone who sees the traffic has it." : "The attacker has it." : info.unknown ? "Unknown origin." : "The attacker cannot reach it."}</>
          : <><i className="key-known" /> attacker has it <i className="key-seen" /> visible in the traffic <i className="key-free" /> not reachable <i className="key-unknown" /> unknown. {path.size ? "The red lines are the path to the selected item." : "Select an exposed item on the timeline to see its path."}</>}
      </p>
    </div>
  );
}
