export type Status = "READABLE" | "NOT REACHABLE" | "UNKNOWN";
export type Step = { n: number; t: number; label: string };
export type FixInfo = { id: string; name: string; about: string };
export type Count = { total: number; readable: number; unknown: number; safe: number };

export type RunItem = { uid: string; name: string; kind: string; device: string; size: number; t: number; step: number };
export type RunEvent = { t: number; device: string; kind: string; label: string; step: number; details: { who?: string } };

export type Run = {
  run_id: string;
  app: string | null;
  app_name: string;
  app_about: string;
  scenario: string | null;
  scenario_name: string;
  scenario_about: string;
  fixes_on: string[];
  fixes: FixInfo[];
  network_fixes: FixInfo[];
  weaknesses: string[];
  suggest: { disaster: string; device: string | null; step: number } | null;
  steps: Step[];
  devices: { name: string; role: string }[];
  items: RunItem[];
  events: RunEvent[];
  deliveries: { uid: string; device: string; step: number }[];
  warnings: string[];
  counts: { ops: number; messages: number; nodes: number; edges: number };
};

export type PathStep = { node: string; rule: string; text: string; t: number; inputs: string[]; uncertain: boolean };
export type AnalysisItem = {
  uid: string; name: string; kind: string; t: number; device: string; status: Status; when: "past" | "future"; path: PathStep[];
};
export type Healing = { state: "healed" | "immediate" | "never" | "unknown" | "no_data"; text: string; step?: number; items_exposed?: number };
export type Analysis = {
  disaster: string; disaster_name: string; device: string | null; step: number;
  items: AnalysisItem[]; all: Count; past: Count; future: Count; healing: Healing;
  impersonation: { device: string; text: string }[];
  active: boolean; warnings: string[]; stolen: string[]; reached: string[]; assumption: string;
};

export type Proof = {
  ok: boolean; errors: string[]; opened: number; total: number; keys_obtained: number; brute_tries: number;
  brute_opened: number; isolation: string; seconds: number; simulated_break: boolean; unproved: number;
  rows: { uid: string; name: string; kind: string; predicted: Status; opened: boolean; ok: boolean; unproved: boolean; text: string | null }[];
};

export type Cost = { messages: number; bytes: number; crypto_ops: number };
export type Outcome = {
  run_id: string; past: Count; future: Count; healing: Healing; exposed: number; total: number;
  items: { uid: string; name: string; kind: string; status: Status; when: string; device: string }[];
  impersonation: string[]; proof_ok: boolean; proof_errors: string[]; proof_opened: number; cost: Cost;
};
export type Attempt = Outcome & { fixes: string[]; names: string[]; extra: Cost; removed: number };
export type FixResult = {
  before: Outcome; best: Attempt | null; tried: Attempt[]; message: string; still_exposed: string[]; notes: string[]; engine_errors: string[];
};
export type Job<T> = { id: string; state: "running" | "done" | "failed"; done: number; total: number; label: string; result: T | null; error?: string };

export type AppInfo = {
  id: string; name: string; about: string; weaknesses: string[]; fixes: FixInfo[]; network_fixes: FixInfo[];
  scenarios: { id: string; name: string; about: string }[];
};
export type RunMeta = {
  run_id: string; app?: string; scenario?: string; fixes?: string[]; command: string; created: number; has_secrets: boolean; name?: string;
};

export type GraphNode = {
  id: string; kind: string; row: string; label: string; device: string; step: number; t: number; unknown: boolean; captured: boolean;
};
export type GraphEdge = { rule: string; in: string[]; out: string; broken_only: boolean };
export type GraphData = { nodes: GraphNode[]; edges: GraphEdge[] };

export type Risk = {
  total: number; steps: Step[]; worst: { exposed: number; device: string | null; step: number };
  rows: { device: string | null; cells: { step: number; readable: number; unknown: number }[] }[];
};

export type NetworkData = {
  app_messages: number; app_bytes: number; messages: number; length_known: number; size_classes: number; unique_sizes: number;
  rows: { uid: string; name: string; kind: string; fields: string; cipher_bytes: number; true_bytes: number }[];
  wire: null | {
    version: string; cipher: string; group: string; post_quantum: boolean; records: number; bytes: number;
    searched: number; found: number; sizes_learned: number; of: number;
  };
};

export type Question = { run_id: string; disaster: string; device: string | null; step: number; active: boolean };

async function call(path: string, body?: unknown): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(path, body === undefined ? undefined : {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-KeyFall": "1" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error("KeyFall is not answering. Check that `keyfall serve` is still running.");
  }
  if (!response.ok) {
    const detail = await response.json().then((d) => d.detail, () => null);
    throw new Error(typeof detail === "string" ? detail : `The request failed (${response.status}).`);
  }
  return response;
}

export const get = <T,>(path: string): Promise<T> => call(path).then((r) => r.json());
export const post = <T,>(path: string, body: unknown): Promise<T> => call(path, body).then((r) => r.json());
export const postForFile = (path: string, body: unknown) => call(path, body).then((r) => r.blob());

/** Waits for a background job and reports its progress. */
export async function follow<T>(job: Job<T>, onProgress: (job: Job<T>) => void, stopped: () => boolean): Promise<T | null> {
  while (!stopped()) {
    onProgress(job);
    if (job.state === "done") return job.result;
    if (job.state === "failed") throw new Error(job.error ?? "The job failed.");
    await new Promise((r) => setTimeout(r, 250));
    job = await get<Job<T>>(`/api/jobs/${job.id}`);
  }
  return null;
}

export const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
export const plural = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;
