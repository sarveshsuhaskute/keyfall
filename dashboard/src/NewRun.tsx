import { useEffect, useRef, useState } from "react";
import { type AppInfo, follow, type Job, message, post } from "./api";

export function NewRun({ apps, open, onClose, onDone }: {
  apps: AppInfo[]; open: boolean; onClose: () => void; onDone: (runId: string) => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [app, setApp] = useState(apps[0]?.id ?? "");
  const [scenario, setScenario] = useState("");
  const [fixes, setFixes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const info = apps.find((a) => a.id === app) ?? apps[0];

  useEffect(() => {
    const d = ref.current;
    if (open && !d?.open) { setError(""); d?.showModal(); }
    if (!open && d?.open) d.close();
  }, [open]);

  if (!info) return null;
  const chosen = info.scenarios.find((s) => s.id === scenario) ?? info.scenarios[0];

  async function start(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const job = await post<Job<{ run_id: string }>>("/api/runs", { app: info.id, scenario: chosen.id, fixes });
      const done = await follow(job, () => {}, () => false);
      if (done) onDone(done.run_id);
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <dialog ref={ref} onClose={onClose} aria-labelledby="new-run-title">
      <form onSubmit={start}>
        <h2 id="new-run-title">Record a new run</h2>
        <label>App
          <select value={info.id} onChange={(e) => { setApp(e.target.value); setFixes([]); setScenario(""); }}>
            {apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
        </label>
        <label>Scenario
          <select value={chosen.id} onChange={(e) => setScenario(e.target.value)}>
            {info.scenarios.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </label>
        <p className="soft">{chosen.about}</p>
        {info.fixes.length + info.network_fixes.length > 0 && <fieldset>
          <legend>Fixes to switch on</legend>
          {[...info.fixes, ...info.network_fixes].map((f) => (
            <label key={f.id} className="check">
              <input type="checkbox" checked={fixes.includes(f.id)}
                onChange={(e) => setFixes((x) => e.target.checked ? [...x, f.id] : x.filter((y) => y !== f.id))} />
              <span><b>{f.name}</b><br />{f.about}</span>
            </label>
          ))}
        </fieldset>}
        {error && <p className="problem" role="alert">{error}</p>}
        <div className="row">
          <button type="submit" className="main" disabled={busy}>{busy ? "Recording…" : "Record run"}</button>
          <button type="button" onClick={onClose} disabled={busy}>Cancel</button>
        </div>
      </form>
    </dialog>
  );
}
