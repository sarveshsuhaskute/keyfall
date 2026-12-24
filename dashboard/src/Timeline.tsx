import { useEffect, useMemo, useRef, useState } from "react";
import type { Analysis, Run, Status } from "./api";
import { Glyph, WORD } from "./Glyph";

const ROW = 58;
const HEAD = 34;
const FOOT = 40;
const NAME = 92;

type Props = {
  run: Run;
  analysis: Analysis | null;
  step: number;
  onStep: (step: number) => void;
  selected: string | null;
  onSelect: (uid: string) => void;
  disaster: string;
  device: string | null;
};

const SHORT: Record<string, string> = { message: "M", file: "F", backup: "B", data: "D" };

export function Timeline({ run, analysis, step, onStep, selected, onSelect, disaster, device }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(1000);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const watch = new ResizeObserver(([e]) => setWidth(e.contentRect.width));
    watch.observe(el);
    return () => watch.disconnect();
  }, []);

  const count = run.steps.length;
  const col = Math.min(150, Math.max(29, (width - NAME - 12) / count));
  const total = Math.max(width, NAME + col * count + 12);
  const height = HEAD + ROW * run.devices.length + FOOT;
  const x = (s: number) => NAME + col * s + col / 2;
  const row = useMemo(() => new Map(run.devices.map((d, i) => [d.name, HEAD + ROW * i + ROW / 2])), [run]);
  const status = useMemo(() => new Map(analysis?.items.map((i) => [i.uid, i.status])), [analysis]);
  const markerX = NAME + col * (step + 1);

  // On a narrow screen, bring the marker into view when a run opens.
  useEffect(() => {
    const el = box.current;
    if (el && el.scrollWidth > el.clientWidth) el.scrollLeft = markerX - el.clientWidth / 2;
  }, [run, width]); // eslint-disable-line -- not on every marker move

  const broken = disaster === "broken_x25519";

  // A short code per item, such as M4 or B1, counted within its kind.
  const codes = useMemo(() => {
    const seen: Record<string, number> = {};
    return new Map(run.items.map((i) => {
      seen[i.kind] = (seen[i.kind] ?? 0) + 1;
      return [i.uid, `${SHORT[i.kind] ?? i.kind[0].toUpperCase()}${seen[i.kind]}`];
    }));
  }, [run]);

  const presence = useMemo(() => run.devices.map((d) => {
    const at = (kind: string) => run.events.find((e) => e.kind === kind && e.details.who === d.name)?.step;
    return { name: d.name, role: d.role, from: at("join") ?? 0, to: at("remove") };
  }), [run]);

  function move(clientX: number) {
    const el = box.current;
    if (!el) return;
    const inside = clientX - el.getBoundingClientRect().left + el.scrollLeft;
    onStep(Math.max(0, Math.min(count - 1, Math.round((inside - NAME) / col) - 1)));
  }

  function keys(e: React.KeyboardEvent) {
    const jump: Record<string, number> = {
      ArrowLeft: step - 1, ArrowDown: step - 1, ArrowRight: step + 1, ArrowUp: step + 1,
      PageDown: step - 5, PageUp: step + 5, Home: 0, End: count - 1,
    };
    if (e.key in jump) {
      e.preventDefault();
      onStep(Math.max(0, Math.min(count - 1, jump[e.key])));
    }
  }

  function itemKeys(e: React.KeyboardEvent, index: number) {
    const next = e.key === "ArrowRight" ? index + 1 : e.key === "ArrowLeft" ? index - 1 : -1;
    const target = run.items[next];
    if (target) {
      e.preventDefault();
      onSelect(target.uid);
      box.current?.querySelector<HTMLButtonElement>(`[data-uid="${target.uid}"]`)?.focus();
    }
  }

  const tabStop = selected ?? run.items[0]?.uid;
  const handleLeft = Math.max(NAME + 62, Math.min(total - 66, markerX));

  return (
    <div className="timeline" ref={box}>
      <div className="lane" style={{ width: total, height }}>
        <div className="after" style={{ left: markerX, width: Math.max(0, total - markerX) }} />
        <svg width={total} height={height} aria-hidden="true">
          {run.steps.map((s) => (
            <text key={s.n} x={x(s.n)} y={20} className={`tick ${s.n === step ? "now" : ""}`}>{s.n}</text>
          ))}
          {presence.map((p) => {
            const y = row.get(p.name)!;
            const start = p.role === "server" ? NAME : x(p.from) - col / 2 + 4;
            const end = p.to === undefined ? total - 8 : x(p.to);
            return (
              <g key={p.name}>
                <line x1={start} x2={end} y1={y} y2={y} className={`wire ${p.role} ${p.name === device && !broken ? "target" : ""}`} />
                {p.role !== "server" && <circle cx={start} cy={y} r={4.5} className="joined" />}
                {p.to !== undefined && (
                  <>
                    <line x1={end} x2={total - 8} y1={y} y2={y} className="gone" />
                    <path d={`M${end - 6} ${y - 6}l12 12m0-12l-12 12`} className="removed" />
                    <text x={end + 12} y={y + 18} className="note">removed</text>
                  </>
                )}
                {p.from > 1 && <text x={start - 10} y={y + 5} className="note join">joins</text>}
              </g>
            );
          })}
          {run.items.map((i) => {
            const got = run.deliveries.filter((d) => d.uid === i.uid).map((d) => row.get(d.device) ?? 0);
            const y = row.get(i.device) ?? HEAD;
            // A backup or a stored file goes to the server.
            if (i.kind === "backup") for (const d of run.devices) if (d.role === "server") got.push(row.get(d.name)!);
            if (!got.length) return null;
            return (
              <g key={i.uid} className={`sent ${i.uid === selected ? "picked" : ""}`}>
                <line x1={x(i.step)} x2={x(i.step)} y1={Math.min(y, ...got)} y2={Math.max(y, ...got)} />
                {got.map((g) => <circle key={g} cx={x(i.step)} cy={g} r={3} />)}
              </g>
            );
          })}
          {run.events.filter((e) => e.kind === "key_change").map((e, n) => (
            <g key={n} transform={`translate(${x(e.step) + Math.min(14, col / 2 - 5)} ${(row.get(e.device) ?? HEAD) + 17})`} className="rekey">
              <title>{`${e.label}, step ${e.step}`}</title>
              <circle cx="0" cy="0" r="4" /><path d="M0 4v9M0 12h4" />
            </g>
          ))}
          <line x1={markerX} x2={markerX} y1={26} y2={height - FOOT + 6} className="blade" />
        </svg>
        {run.devices.map((d) => (
          <div key={d.name} className={`name ${d.name === device && !broken ? "target" : ""}`} style={{ top: row.get(d.name)! - 13 }}>
            {d.name}
          </div>
        ))}
        {run.items.map((i, n) => {
          const s: Status | null = status.get(i.uid) ?? null;
          return (
            <button key={i.uid} data-uid={i.uid} type="button" tabIndex={i.uid === tabStop ? 0 : -1}
              className={`item ${i.uid === selected ? "picked" : ""}`} aria-pressed={i.uid === selected}
              style={{ left: x(i.step) - 17, top: (row.get(i.device) ?? HEAD) - 17 }}
              onClick={() => onSelect(i.uid)} onKeyDown={(e) => itemKeys(e, n)}
              title={`${i.name}${s ? ": " + WORD[s] : ""}`}
              aria-label={`${i.name}, step ${i.step}${s ? ", " + WORD[s] : ""}`}>
              <Glyph status={s} />
              <span className="code">{codes.get(i.uid)}</span>
            </button>
          );
        })}
        <div className={`handle ${dragging ? "held" : ""}`} style={{ left: handleLeft, top: height - FOOT + 4 }}
          role="slider" tabIndex={0} aria-label={broken ? "Moment of the break" : "Moment of the theft"}
          aria-valuemin={0} aria-valuemax={count - 1} aria-valuenow={step}
          aria-valuetext={`After step ${step}: ${run.steps[step]?.label}`}
          onKeyDown={keys}
          onPointerDown={(e) => { e.currentTarget.setPointerCapture(e.pointerId); setDragging(true); }}
          onPointerMove={(e) => dragging && move(e.clientX)}
          onPointerUp={() => setDragging(false)} onPointerCancel={() => setDragging(false)}>
          <span aria-hidden="true">◂</span> {broken ? "break" : "theft"} <span aria-hidden="true">▸</span>
        </div>
      </div>
    </div>
  );
}
