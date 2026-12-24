import { useEffect, useState } from "react";
import { follow, get, type Job, message, type NetworkData, plural, post, type Run } from "./api";

/** One bar per message: how big it is on the server. Equal bars tell the listener nothing. */
function Sizes({ data, max, label }: { data: NetworkData; max: number; label: string }) {
  const rows = data.rows.filter((r) => r.kind === "message");
  const w = 18, gap = 3, h = 120;
  return (
    <figure>
      <figcaption>{label}</figcaption>
      <div className="scroll">
        <svg width={rows.length * (w + gap) + 46} height={h + 18} role="img"
          aria-label={`Encrypted size of each of ${rows.length} messages, in ${data.size_classes} different sizes`}>
          <line x1="44" x2={rows.length * (w + gap) + 46} y1={h} y2={h} className="axis" />
          <text x="40" y="10" className="y">{max} B</text>
          <text x="40" y={h} className="y">0</text>
          {rows.map((r, i) => {
            const tall = Math.max(4, (r.cipher_bytes / max) * (h - 6));
            const x = 46 + i * (w + gap);
            return (
              <path key={r.uid} d={`M${x} ${h}v${-(tall - 3)}q0 -3 3 -3h${w - 6}q3 0 3 3v${tall - 3}z`}>
                <title>{`${r.name}: ${r.cipher_bytes} bytes encrypted. The message itself is ${r.true_bytes} bytes.`}</title>
              </path>
            );
          })}
        </svg>
      </div>
    </figure>
  );
}

function Facts({ data }: { data: NetworkData }) {
  return (
    <ul className="facts-list">
      <li>Learns the exact length of <b>{data.length_known} of {data.messages}</b> messages.</li>
      <li>Sees <b>{plural(data.size_classes, "different size")}</b>; {data.unique_sizes} messages have a size no other has.</li>
    </ul>
  );
}

export function Network({ run }: { run: Run }) {
  const [data, setData] = useState<NetworkData | null>(null);
  const [padded, setPadded] = useState<NetworkData | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const already = run.network_fixes.some((f) => run.fixes_on.includes(f.id));

  useEffect(() => {
    setData(null); setPadded(null); setError(""); setBusy(false);
    let live = true;
    get<NetworkData>(`/api/runs/${run.run_id}/network`).then((d) => live && setData(d), (e) => live && setError(message(e)));
    return () => { live = false; };
  }, [run.run_id]);

  async function pad() {
    setBusy(true); setError("");
    try {
      const job = await post<Job<NetworkData>>(`/api/runs/${run.run_id}/padded`, {});
      setPadded(await follow(job, () => {}, () => false));
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  }

  if (error && !data) return <p className="problem" role="alert">{error}</p>;
  if (!data) return <p className="loading" role="status">Reading the captured traffic…</p>;
  const w = data.wire;
  const max = Math.max(1, ...data.rows.filter((r) => r.kind === "message").map((r) => r.cipher_bytes),
    ...(padded?.rows.map((r) => r.cipher_bytes) ?? []));

  return (
    <div className="network">
      <p>Encryption hides what is said. It does not hide who talks, when, or how much. No keys are used on this page.</p>
      <div className="sides">
        <section className="side">
          <h3>Someone on the same Wi-Fi</h3>
          {w ? (
            <>
              <ul className="facts-list">
                <li><b>{w.version}</b>, {w.cipher}.</li>
                <li>Key exchange <b>{w.group}</b>{w.post_quantum ? ", a post-quantum hybrid" : ", which a quantum computer could break"}.</li>
                <li>Searched {w.records} records for {w.searched} pieces of the app's data: <b>{w.found} visible</b>.</li>
                <li>Still learns the exact size of <b>{w.sizes_learned} of {w.of}</b> items. TLS does not hide length.</li>
              </ul>
              <p><a href={`/api/runs/${run.run_id}/pcap`} download>Download the packets (.pcap)</a> for Wireshark. The TLS bytes are real; KeyFall made the IP and TCP headers.</p>
            </>
          ) : <p>This run has no network capture. Record it again to get one.</p>}
        </section>
        <section className="side">
          <h3>The server, or a relay inside TLS</h3>
          <Facts data={data} />
          <p className="soft">It also reads who sent each message and when: {data.rows[0]?.fields.split(", ").slice(0, 2).join(", ") || "no readable fields"}.</p>
        </section>
      </div>

      {data.messages > 0 && (
        <>
          <Sizes data={data} max={max} label="Encrypted size of each message, as recorded" />
          {padded && <><Sizes data={padded} max={max} label="With every message padded to one size" /><Facts data={padded} /></>}
          {run.network_fixes.length > 0 && !already && !padded && (
            <button type="button" className="main" onClick={pad} disabled={busy}>{busy ? "Recording again…" : "Pad the messages and record again"}</button>
          )}
          {already && <p>This run already pads its messages.</p>}
        </>
      )}
      {error && <p className="problem" role="alert">{error}</p>}
      <details>
        <summary>Table of what the server sees</summary>
        <div className="scroll">
          <table>
            <thead><tr><th>Item</th><th>Readable fields</th><th className="num">Encrypted bytes</th><th className="num">Real length</th></tr></thead>
            <tbody>{data.rows.map((r) => (
              <tr key={r.uid}><td>{r.name}</td><td><code>{r.fields}</code></td><td className="num">{r.cipher_bytes}</td><td className="num">{r.true_bytes}</td></tr>
            ))}</tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
