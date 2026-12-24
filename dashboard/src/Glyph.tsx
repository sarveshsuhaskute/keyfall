import type { Status } from "./api";

export const WORD: Record<Status, string> = { READABLE: "Exposed", "NOT REACHABLE": "Not reachable", UNKNOWN: "Unknown" };
export const TONE: Record<Status, string> = { READABLE: "open", "NOT REACHABLE": "shut", UNKNOWN: "unk" };

/** Status is shown by shape and symbol as well as color: open eye, closed lock, question mark. */
export function Glyph({ status, size = 26 }: { status: Status | null; size?: number }) {
  return (
    <svg className={`glyph ${status ? TONE[status] : "idle"}`} width={size} height={size} viewBox="0 0 26 26" aria-hidden="true">
      {status === "READABLE" && (
        <>
          <rect x="1" y="1" width="24" height="24" className="body" />
          <path d="M4.5 13c4.5-6.4 12.5-6.4 17 0-4.500 6.400-12.500 6.400-17 0z" className="mark" />
          <circle cx="13" cy="13" r="2.600" className="dot" />
        </>
      )}
      {status === "NOT REACHABLE" && (
        <>
          <circle cx="13" cy="13" r="11" className="body" />
          <rect x="8" y="12" width="10" height="7.500" rx="1.200" className="dot" />
          <path d="M10 12V9.800a3 3 0 0 1 6 0V12" className="mark" />
        </>
      )}
      {status === "UNKNOWN" && (
        <>
          <path d="M13 1 25 13 13 25 1 13z" className="body" />
          <path d="M10.300 10.600a2.700 2.700 0 1 1 3.900 2.400c-.8.400-1.200.8-1.200 1.800" className="mark" />
          <circle cx="13" cy="18" r="1.300" className="dot" />
        </>
      )}
      {!status && <circle cx="13" cy="13" r="7" className="body" />}
    </svg>
  );
}

export function Tag({ status }: { status: Status }) {
  return (
    <span className={`tag ${TONE[status]}`}>
      <Glyph status={status} size={18} /> {WORD[status]}
    </span>
  );
}
