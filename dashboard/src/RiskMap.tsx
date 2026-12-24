import { useEffect, useState } from "react";
import { get, message, type Risk, type Run } from "./api";

/* One cell per device and moment. Darker means more is exposed; the number says how much. */
const RAMP = ["#ffffff", "#fbe3e0", "#f3bcb6", "#e8918a", "#da6158", "#c5281c", "#9a1f16"];

function level(n: number, total: number) {
  return n === 0 ? 0 : Math.max(1, Math.round((n / Math.max(1, total)) * (RAMP.length - 1)));
}

export function RiskMap({ run, disaster, active, device, step, onPick, title }: {
  run: Run | string; disaster: string; active: boolean; device: string | null; step: number;
  onPick?: (device: string | null, step: number) => void; title?: string;
}) {
  const runId = typeof run === "string" ? run : run.run_id;
  const [risk, setRisk] = useState<Risk | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    setRisk(null); setError("");
    let live = true;
    get<Risk>(`/api/runs/${runId}/riskmap?disaster=${disaster}&active=${active}`)
      .then((r) => live && setRisk(r), (e) => live && setError(message(e)));
    return () => { live = false; };
  }, [runId, disaster, active]);

  if (error) return <p className="problem" role="alert">{error}</p>;
  if (!risk) return <p className="loading" role="status">Asking the question at every moment…</p>;
  if (!risk.rows.length) return <p className="empty">This run has no device that this disaster applies to.</p>;

  return (
    <div className="risk">
      {title && <h3>{title}</h3>}
      <p>
        {risk.worst.exposed === 0 ? "Nothing is exposed at any moment." : <>
          Worst moment: <b>{risk.worst.exposed} of {risk.total}</b> items, {risk.worst.device ? `${risk.worst.device}, ` : ""}after step {risk.worst.step}.
        </>}
      </p>
      <div className="scroll">
        <table className="heat">
          <caption className="sr">Items exposed out of {risk.total} if the disaster happens after each step</caption>
          <thead>
            <tr><th scope="col">after step</th>{risk.steps.map((s) => <th key={s.n} scope="col" title={s.label}>{s.n}</th>)}</tr>
          </thead>
          <tbody>
            {risk.rows.map((row) => (
              <tr key={row.device ?? "all"}>
                <th scope="row">{row.device ?? "everyone"}</th>
                {row.cells.map((c) => {
                  const n = c.readable + c.unknown;
                  const at = level(n, risk.total);
                  const here = c.step === step && (row.device === null || row.device === device);
                  const text = `${row.device ?? "Everyone"}, after step ${c.step}: ${n} of ${risk.total} exposed${c.unknown ? `, ${c.unknown} of them unknown` : ""}`;
                  return (
                    <td key={c.step}>
                      <button type="button" className={here ? "here" : ""} style={{ background: RAMP[at], color: at >= 4 ? "#fff" : "var(--ink)" }}
                        title={text} aria-label={text} aria-pressed={here} disabled={!onPick} onClick={() => onPick?.(row.device, c.step)}>
                        {n}{c.unknown ? "?" : ""}
                      </button>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {onPick && <p className="soft">Each number is how many of the {risk.total} items are exposed. Choose a cell to move the marker there.</p>}
    </div>
  );
}
