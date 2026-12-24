import { type Analysis, type Attempt, type Cost, type FixResult, type Job, type Outcome, plural, type Proof } from "./api";
import { Glyph, Tag, WORD } from "./Glyph";

export function PathPanel({ analysis, selected }: { analysis: Analysis | null; selected: string | null }) {
  const item = analysis?.items.find((i) => i.uid === selected);
  if (!analysis || !item) {
    return (
      <aside className="path" aria-label="Attack path">
        <h2>How would they read it?</h2>
        <p className="soft">Select an item on the timeline to see each step the attacker takes.</p>
      </aside>
    );
  }
  return (
    <aside className="path" aria-label="Attack path" aria-live="polite">
      <h2>{item.name}</h2>
      <p className="path-status"><Tag status={item.status} /> <span className="soft">{item.when === "past" ? "before" : "after"} the {analysis.device ? "theft" : "break"}</span></p>
      {item.path.length ? (
        <ol>{item.path.map((s, n) => <li key={n} className={s.uncertain ? "unsure" : ""}>{s.text}</li>)}</ol>
      ) : (
        <p>No rule leads from what the attacker has to this item.</p>
      )}
      {item.status === "NOT REACHABLE" && <p className="soft">This holds under KeyFall's rules. It is not a proof of security.</p>}
    </aside>
  );
}

export function ProofPanel({ proof, busy, error, onRun }: { proof: Proof | null; busy: boolean; error: string; onRun: () => void }) {
  if (busy) return <p className="loading" role="status">The attacker is working in its own process…</p>;
  if (error) return <div className="problem" role="alert"><p>{error}</p><button type="button" onClick={onRun}>Try again</button></div>;
  if (!proof) {
    return (
      <div className="invite">
        <p>Run a separate attacker process. It gets only the captured traffic and the stolen secrets, and it has to decrypt the messages for real.</p>
        <button type="button" className="main" onClick={onRun}>Prove it</button>
      </div>
    );
  }
  return (
    <div>
      <p className={`verdict ${proof.ok ? "agrees" : "wrong"}`}>
        {proof.ok && proof.unproved > 0 ? `By listening alone, the attacker read ${plural(proof.opened, "item")}. The other ${proof.unproved} at risk are predicted, not proved.`
          : proof.ok ? `Prediction and proof agree. The attacker read ${proof.opened} of ${plural(proof.total, "item")}.`
          : "ENGINE ERROR: the prediction and the proof do not match."}
      </p>
      <p className="soft">
        {proof.brute_tries ? `Then it tried every key it had on every closed ciphertext: ${proof.brute_tries.toLocaleString("en")} tries, ${proof.brute_opened} worked.`
          : "It had nothing more to try: every other ciphertext also needs a value it does not have."} {proof.isolation[0].toUpperCase() + proof.isolation.slice(1)}.
        {proof.unproved > 0 && " Those need the attacker to send messages in the owner's name. KeyFall does not run such an attack."}
        {proof.simulated_break && " X25519 was not really broken: the lab handed over the private keys a future computer might compute."}
      </p>
      <div className="scroll">
        <table>
          <thead><tr><th>Item</th><th>Predicted</th><th>What the attacker read</th></tr></thead>
          <tbody>
            {proof.rows.map((r) => (
              <tr key={r.uid} className={r.ok ? "" : "bad"}>
                <td>{r.name}</td><td><Tag status={r.predicted} /></td>
                <td>{r.opened ? <code>{r.text}</code> : <span className="soft">{r.unproved ? "prediction only, not proved" : "could not be read"}</span>}{!r.ok && <strong> ENGINE ERROR</strong>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const signed = (n: number) => (n > 0 ? "+" : n < 0 ? "−" : "") + Math.abs(n).toLocaleString("en");

function Side({ title, outcome }: { title: string; outcome: Outcome }) {
  return (
    <section className="side">
      <h3>{title}</h3>
      <p className="big">{outcome.exposed}<span> of {outcome.total} exposed</span></p>
      <div className="strip">
        {outcome.items.map((i, n) => (
          <span key={i.uid} title={`${i.name}: ${WORD[i.status]}`} className={n && outcome.items[n - 1].when !== i.when ? "cut" : ""}>
            <Glyph status={i.status} size={22} />
          </span>
        ))}
      </div>
      <dl>
        <div><dt>Past</dt><dd>{outcome.past.readable} of {outcome.past.total}</dd></div>
        <div><dt>Future</dt><dd>{outcome.future.readable} of {outcome.future.total}</dd></div>
        <div><dt>Healing</dt><dd>{outcome.healing.text}</dd></div>
        <div><dt>Proof</dt><dd>{outcome.proof_ok ? "agrees" : "ENGINE ERROR"}</dd></div>
      </dl>
    </section>
  );
}

export function costText(c: Cost) {
  return `${signed(c.messages)} relay messages, ${signed(c.bytes)} bytes, ${signed(c.crypto_ops)} crypto operations`;
}

export function FixPanel({ fix, job, error, onRun, canFix, active }: {
  fix: FixResult | null; job: Job<FixResult> | null; error: string; onRun: () => void; canFix: boolean; active: boolean;
}) {
  if (!canFix) return <p className="empty">This app declares no fixes, so there is nothing to try. Pick a LockChat or LockShare run.</p>;
  if (active) {
    return (
      <div>
        <p>The fix search is tested only against an attacker who listens. A thief with the signing key can sign new keys too, so new keys do not help.</p>
        <p>What helps: report the theft, remove the stolen device so that everyone else changes the shared key, and give the owner a new signing key that the others check in person.</p>
      </div>
    );
  }
  if (error) return <div className="problem" role="alert"><p>{error}</p><button type="button" onClick={onRun}>Try again</button></div>;
  if (job) {
    return (
      <div className="loading" role="status">
        <p>Recording the scenario again with each set of fixes: {job.done} of {job.total || "…"}</p>
        <progress max={job.total || 1} value={job.done} aria-label="Fix sets tried" />
        <p className="soft">{job.label}</p>
      </div>
    );
  }
  if (!fix) {
    return (
      <div className="invite">
        <p>Try every declared fix alone, in pairs and in threes. Each time the scenario runs again with new keys, and the attack is repeated.</p>
        <button type="button" className="main" onClick={onRun}>Find smallest fix</button>
      </div>
    );
  }
  return (
    <div>
      <p className="verdict">{fix.best ? <>Switch on <b>{fix.best.names.join(" + ")}</b>.</> : fix.message}</p>
      <div className="sides">
        <Side title="Now" outcome={fix.before} />
        {fix.best && <Side title="With the fix" outcome={fix.best} />}
      </div>
      {fix.best && <p>Extra cost for the whole run: {costText(fix.best.extra)}.</p>}
      {fix.notes.map((n) => <p key={n} className="note-line">{n}</p>)}
      <details>
        <summary>All {fix.tried.length} sets that were tried</summary>
        <div className="scroll">
          <table>
            <thead><tr><th>Fixes</th><th className="num">Exposed</th><th className="num">Messages</th><th className="num">Bytes</th><th className="num">Crypto operations</th><th>Proof</th></tr></thead>
            <tbody>{fix.tried.map((t: Attempt) => (
              <tr key={t.fixes.join()} className={t.fixes.join() === fix.best?.fixes.join() ? "chosen" : ""}>
                <td>{t.names.join(" + ")}</td><td className="num">{t.exposed} of {t.total}</td><td className="num">{signed(t.extra.messages)}</td>
                <td className="num">{signed(t.extra.bytes)}</td><td className="num">{signed(t.extra.crypto_ops)}</td><td>{t.proof_ok ? "agrees" : "ENGINE ERROR"}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
