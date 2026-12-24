import { useCallback, useEffect, useRef, useState } from "react";
import {
  type Analysis, type AppInfo, type FixResult, follow, get, type Job, message, post, postForFile, type Proof, type Question, type Run, type RunMeta,
} from "./api";
import { Glyph } from "./Glyph";
import { KeyGraph } from "./KeyGraph";
import { Network } from "./Network";
import { NewRun } from "./NewRun";
import { FixPanel, PathPanel, ProofPanel } from "./Panels";
import { RiskMap } from "./RiskMap";
import { Timeline } from "./Timeline";

type Tab = "proof" | "fix" | "risk" | "network" | "graph";
const TABS: [Tab, string][] = [["proof", "Prove it"], ["fix", "Find smallest fix"], ["risk", "Risk map"], ["network", "Network"], ["graph", "Key graph"]];
const HEALING = { healed: "Heals", immediate: "Heals at once", never: "Never heals", unknown: "Unknown", no_data: "No later data" };

export function App() {
  const [apps, setApps] = useState<AppInfo[]>([]);
  const [disasters, setDisasters] = useState<{ id: string; name: string }[]>([]);
  const [runs, setRuns] = useState<RunMeta[] | null>(null);
  const [fatal, setFatal] = useState("");
  const [run, setRun] = useState<Run | null>(null);
  const [runError, setRunError] = useState("");
  const [disaster, setDisaster] = useState("stolen_device");
  const [device, setDevice] = useState<string | null>(null);
  const [step, setStep] = useState(0);
  const [sends, setSends] = useState(false); // does the thief also send messages?
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("proof");
  const [proof, setProof] = useState<Proof | null>(null);
  const [proving, setProving] = useState(false);
  const [proofError, setProofError] = useState("");
  const [fix, setFix] = useState<FixResult | null>(null);
  const [fixJob, setFixJob] = useState<Job<FixResult> | null>(null);
  const [fixId, setFixId] = useState<string | null>(null);
  const [fixError, setFixError] = useState("");
  const [recording, setRecording] = useState(false);
  const [saving, setSaving] = useState(false);
  const asked = useRef(0); // number of the newest question, so late answers are ignored

  const loadRun = useCallback(async (id: string) => {
    setRunError("");
    try {
      const r = await get<Run>(`/api/runs/${encodeURIComponent(id)}`);
      const s = r.suggest;
      setAnalysis(null);
      setRun(r);
      setDisaster(s?.disaster ?? "stolen_device");
      setDevice(s?.device ?? r.devices.find((d) => d.role !== "server")?.name ?? r.devices[0]?.name ?? null);
      setStep(Math.min(s?.step ?? Math.floor(r.steps.length / 2), Math.max(0, r.steps.length - 1)));
      setSends(false);
      setSelected(null);
      history.replaceState(null, "", `?run=${encodeURIComponent(id)}`);
    } catch (e) {
      setRunError(message(e));
    }
  }, []);

  const start = useCallback(async () => {
    setFatal("");
    try {
      const [a, r] = await Promise.all([
        get<{ apps: AppInfo[]; disasters: { id: string; name: string }[] }>("/api/apps"), get<{ runs: RunMeta[] }>("/api/runs"),
      ]);
      setApps(a.apps); setDisasters(a.disasters); setRuns(r.runs);
      const wanted = new URLSearchParams(location.search).get("run");
      const first = r.runs.find((x) => x.run_id === wanted) ?? r.runs.find((x) => x.app && !x.fixes?.length) ?? r.runs[0];
      if (first) await loadRun(first.run_id);
    } catch (e) {
      setFatal(message(e));
    }
  }, [loadRun]);
  useEffect(() => { void start(); }, [start]);

  const active = sends && disaster === "stolen_device";
  const question: Question | null = run && { active, run_id: run.run_id, disaster, device: disaster === "broken_x25519" ? null : device, step };
  const key = JSON.stringify(question);

  useEffect(() => {
    if (!question) return;
    const mine = ++asked.current;
    // Old proof and fix results belong to the old question.
    setProof(null); setProofError(""); setProving(false); setFix(null); setFixId(null); setFixError(""); setFixJob(null);
    post<Analysis>("/api/analyze", question).then(
      (a) => {
        if (mine !== asked.current) return;
        setAnalysis(a); setRunError("");
        setSelected((s) => s ?? a.items.find((i) => i.status === "READABLE" && i.when === "future")?.uid ?? a.items[0]?.uid ?? null);
      },
      (e) => { if (mine === asked.current) setRunError(message(e)); });
  }, [key]); // eslint-disable-line -- `key` stands for the whole question

  async function prove() {
    const mine = asked.current;
    setTab("proof"); setProving(true); setProofError("");
    try {
      const p = await post<Proof>("/api/prove", question);
      if (mine === asked.current) setProof(p);
    } catch (e) {
      if (mine === asked.current) setProofError(message(e));
    } finally {
      if (mine === asked.current) setProving(false);
    }
  }

  async function findFix() {
    const mine = asked.current;
    const old = () => mine !== asked.current;
    setTab("fix"); setFix(null); setFixError("");
    try {
      const job = await post<Job<FixResult>>("/api/fix", question);
      if (old()) return;
      setFixJob(job);
      const done = await follow(job, (j) => !old() && setFixJob(j), old);
      if (done && !old()) { setFix(done); setFixId(job.id); }
    } catch (e) {
      if (!old()) setFixError(message(e));
    } finally {
      if (!old()) setFixJob(null);
    }
  }

  async function save() {
    setSaving(true);
    try {
      const blob = await postForFile("/api/report", { ...question, fix_job: fixId });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = `keyfall-report-${run!.run_id}.html`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch (e) {
      setRunError(message(e));
    } finally {
      setSaving(false);
    }
  }

  function chooseDisaster(id: string) {
    setDisaster(id);
    const role = (name: string | null) => run?.devices.find((d) => d.name === name)?.role;
    const wantServer = id === "leaked_server";
    if (id !== "broken_x25519" && (role(device) === "server") !== wantServer) {
      setDevice(run?.devices.find((d) => (d.role === "server") === wantServer)?.name ?? null);
    }
  }

  async function recorded(id: string) {
    setRecording(false);
    await loadRun(id);
    get<{ runs: RunMeta[] }>("/api/runs").then((r) => setRuns(r.runs), () => {});
  }

  const runName = (r: RunMeta) => {
    const a = apps.find((x) => x.id === r.app);
    if (!a) return r.name ?? r.command.split(" ").slice(-2).join(" ");
    const s = a.scenarios.find((x) => x.id === r.scenario)?.name ?? r.scenario;
    const known = [...a.fixes, ...a.network_fixes];
    if (!known.length) return `${a.name}, ${s?.toLowerCase()} (${r.run_id.slice(9, 15).replace(/(..)(..)(..)/, "$1:$2:$3")})`;
    const f = r.fixes?.length ? `with ${r.fixes.map((id) => known.find((x) => x.id === id)?.name ?? id).join(" + ")}` : "weak";
    return `${a.name}, ${s?.toLowerCase()}, ${f} (${r.run_id.slice(9, 15).replace(/(..)(..)(..)/, "$1:$2:$3")})`;
  };

  if (fatal) {
    return <main className="whole"><h1>KeyFall cannot start</h1><p role="alert">{fatal}</p><button type="button" className="main" onClick={start}>Try again</button></main>;
  }
  if (!runs) return <main className="whole"><p className="loading" role="status">Loading runs…</p></main>;

  const errors = [...(proof?.errors ?? []), ...(fix?.engine_errors ?? [])];
  const targets = run?.devices.filter((d) => (d.role === "server") === (disaster === "leaked_server")) ?? [];
  const broken = disaster === "broken_x25519";
  const warnings = analysis?.warnings ?? run?.warnings ?? [];

  return (
    <>
      <header>
        <img src="/icon.svg" alt="" width="30" height="30" />
        <b className="word">KeyFall</b>
        {runs.length > 0 && (
          <label className="runs"><span className="sr">Recorded run</span>
            <select value={run?.run_id ?? ""} onChange={(e) => void loadRun(e.target.value)}>
              {!run && <option value="">Choose a run</option>}
              {runs.map((r) => <option key={r.run_id} value={r.run_id}>{runName(r)}</option>)}
            </select>
          </label>
        )}
        <button type="button" onClick={() => setRecording(true)}>New run</button>
        <button type="button" onClick={save} disabled={!analysis || saving}>{saving ? "Saving…" : "Save report"}</button>
      </header>
      <NewRun apps={apps} open={recording} onClose={() => setRecording(false)} onDone={(id) => void recorded(id)} />

      <main>
        {errors.length > 0 && <div className="engine-error" role="alert">{errors.map((e) => <p key={e}>{e}</p>)}</div>}
        {runError && <p className="problem" role="alert">{runError}</p>}

        {!run && !runError && runs.length === 0 && (
          <div className="whole">
            <h1>No runs yet</h1>
            <p>Record a scripted chat between real processes with real keys. It takes a few seconds.</p>
            <button type="button" className="main" onClick={() => setRecording(true)}>Record the first run</button>
          </div>
        )}

        {run && (
          <>
            <h1 className="question">
              If{" "}
              {!broken && (
                <select aria-label="Device" value={device ?? ""} onChange={(e) => setDevice(e.target.value)}>
                  {targets.map((d) => <option key={d.name} value={d.name}>{d.name}{disaster === "stolen_device" ? "'s phone" : ""}</option>)}
                </select>
              )}{" "}
              <select aria-label="Disaster" value={disaster} onChange={(e) => chooseDisaster(e.target.value)}>
                {disasters.map((d) => <option key={d.id} value={d.id}>{({
                  stolen_device: "is stolen", removed_member: "is removed but keeps every key", leaked_server: "is leaked", broken_x25519: "X25519 is broken",
                } as Record<string, string>)[d.id] ?? d.name}</option>)}
              </select>{" "}
              <select aria-label="Moment" value={step} onChange={(e) => setStep(Number(e.target.value))}>
                {run.steps.map((s) => <option key={s.n} value={s.n}>after step {s.n}: {s.label}</option>)}
              </select>
              {disaster === "stolen_device" && (
                <>{" "}and the thief{" "}
                  <select aria-label="What the thief does" value={sends ? "sends" : "listens"} onChange={(e) => setSends(e.target.value === "sends")}>
                    <option value="listens">only listens</option>
                    <option value="sends">also sends messages</option>
                  </select>
                </>
              )}
              <span className="answer">
                {analysis
                  ? <>the attacker {analysis.active ? "could" : "can"} read <strong className={analysis.all.readable ? "open" : "shut"}>{analysis.all.readable} of {analysis.all.total}</strong> items{analysis.all.unknown > 0 && <>, and <strong className="unk">{analysis.all.unknown}</strong> {analysis.all.unknown === 1 ? "is" : "are"} unknown</>}.{analysis.active && " This is a prediction."}</>
                  : "working it out…"}
              </span>
            </h1>

            <dl className="facts">
              <div><dt>Past</dt><dd>{analysis ? `${analysis.past.readable} of ${analysis.past.total} exposed` : "…"}</dd></div>
              <div><dt>Future</dt><dd>{analysis ? `${analysis.future.readable} of ${analysis.future.total} exposed` : "…"}</dd></div>
              <div className="wide"><dt>{analysis ? HEALING[analysis.healing.state] : "Healing"}</dt>
                <dd>{analysis?.healing.text ?? "…"}{analysis?.healing.state === "healed" && ` New data is safe from step ${analysis.healing.step}.`}</dd></div>
              <div className="wide"><dt>Impersonation</dt><dd>{analysis ? analysis.impersonation.map((i) => i.text).join(" ") || "No signing key was taken." : "…"}</dd></div>
            </dl>

            <div className="work">
              <div className="left">
                <Timeline run={run} analysis={analysis} step={step} onStep={setStep} selected={selected} onSelect={setSelected} disaster={disaster} device={device} />
                <p className="legend">
                  <span><Glyph status="READABLE" size={20} /> exposed</span><span><Glyph status="NOT REACHABLE" size={20} /> not reachable</span>
                  <span><Glyph status="UNKNOWN" size={20} /> unknown</span>
                  <span><svg width="12" height="20" className="rekey" aria-hidden="true"><g transform="translate(5 5)"><circle r="4" /><path d="M0 4v9M0 12h4" /></g></svg> new shared key</span>
                  <span className="soft">Drag the marker, or focus it and use the arrow keys.</span>
                </p>
                {warnings.length > 0 && <details className="warnings" open><summary>{warnings.length === 1 ? "1 warning" : `${warnings.length} warnings`}</summary><ul>{warnings.map((w) => <li key={w}>{w}</li>)}</ul></details>}

                <div className="tabs" role="tablist" aria-label="Details">
                  {TABS.map(([id, name], n) => (
                    <button key={id} type="button" role="tab" id={`tab-${id}`} aria-selected={tab === id} aria-controls="panel" tabIndex={tab === id ? 0 : -1}
                      onKeyDown={(e) => {
                        const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
                        if (d) { const next = TABS[(n + d + TABS.length) % TABS.length][0]; setTab(next); document.getElementById(`tab-${next}`)?.focus(); }
                      }}
                      onClick={() => {
                        setTab(id);
                        if (id === "proof" && !proof && !proving) void prove();
                        if (id === "fix" && !fix && !fixJob && run.fixes.length && !active) void findFix();
                      }}>{name}</button>
                  ))}
                </div>
                <section id="panel" role="tabpanel" aria-labelledby={`tab-${tab}`} className="panel">
                  {tab === "proof" && <ProofPanel proof={proof} busy={proving} error={proofError} onRun={prove} />}
                  {tab === "fix" && <FixPanel fix={fix} job={fixJob} error={fixError} onRun={findFix} canFix={run.fixes.length > 0} active={active} />}
                  {tab === "risk" && (
                    <>
                      <RiskMap run={run} disaster={disaster} active={active} device={device} step={step}
                        onPick={(d, s) => { if (d) setDevice(d); setStep(s); }} title={fix?.best ? "As the app is now" : undefined} />
                      {fix?.best && <RiskMap run={fix.best.run_id} disaster={disaster} active={false} device={null} step={-1}
                        title={`With the fix: ${fix.best.names.join(" + ")}`} />}
                    </>
                  )}
                  {tab === "network" && <Network run={run} />}
                  {tab === "graph" && <KeyGraph runId={run.run_id} steps={run.steps.length} analysis={analysis} selected={selected} onSelect={setSelected} />}
                </section>
              </div>
              <PathPanel analysis={analysis} selected={selected} />
            </div>
            <footer>
              <p>{analysis?.assumption} The attacker is assumed to see all app-level ciphertext, as a malicious server or relay would.</p>
              <p>{run.app_name}: {run.scenario_about || run.app_about} {run.counts.ops} steps recorded, {run.counts.messages} messages captured.</p>
            </footer>
          </>
        )}
      </main>
    </>
  );
}
