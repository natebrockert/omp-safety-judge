// Private 0600 JSONL audit log rotation and recent-entries formatter.
import { appendFileSync, chmodSync, existsSync, readFileSync, renameSync, statSync } from "node:fs"
import { redactSecrets } from "./redact.ts"
import { AUDIT_LOG_PATH, EXTENSION_VERSION, MAX_AUDIT_LOG_BYTES } from "./types.ts"

export function appendAuditLog(record: Record<string, unknown>): void {
  try {
    if (existsSync(AUDIT_LOG_PATH)) {
      const st = statSync(AUDIT_LOG_PATH)
      if (st.size > MAX_AUDIT_LOG_BYTES) {
        renameSync(AUDIT_LOG_PATH, `${AUDIT_LOG_PATH}.1`)
      }
    }
    appendFileSync(
      AUDIT_LOG_PATH,
      `${JSON.stringify({ ts: new Date().toISOString(), extVersion: EXTENSION_VERSION, ...record })}\n`,
      { mode: 0o600 },
    )
    chmodSync(AUDIT_LOG_PATH, 0o600)
  } catch {
    // Never fail open or break tool execution on logging error
  }
}

export function formatRecentAuditLines(limit: number): string {
  try {
    if (!existsSync(AUDIT_LOG_PATH)) return "No safety-judge audit log entries yet."
    const rawLines = readFileSync(AUDIT_LOG_PATH, "utf8").split(/\r?\n/).filter(Boolean)
    const slice = rawLines.slice(-limit)
    if (slice.length === 0) return "No safety-judge audit log entries yet."
    const formatted: string[] = []
    for (const line of slice) {
      try {
        const r = JSON.parse(line) as Record<string, unknown>
        const ts = typeof r.ts === "string" ? r.ts.slice(11, 19) : "??:??:??"
        if (typeof r.event === "string") {
          formatted.push(`${ts}  [${r.event}]  mode=${r.mode ?? "-"}  ${r.error ?? ""}`.trim())
          continue
        }
        const dec = String(r.decision ?? "?")
        const tool = String(r.tool ?? "?")
        const trig = String(r.trigger ?? "-")
        const p = typeof r.pAllow === "number" ? `${Math.round(r.pAllow * 100)}%` : "-"
        const ms = typeof r.latencyMs === "number" ? `${r.latencyMs}ms` : "-"
        const stageNote = r.stage2Veto === true ? ", S2-VETO" : r.stage === 2 ? ", S2" : r.stage === 1 ? ", S1" : ""
        formatted.push(`${ts}  ${dec.padEnd(15)}  ${tool.padEnd(5)}  ${trig}  (p=${p}, ${ms}${stageNote})`)
      } catch {
        // skip malformed line
      }
    }
    return formatted.length ? formatted.join("\n") : "No parsable safety-judge audit entries."
  } catch (err) {
    return `Could not read audit log: ${redactSecrets(err instanceof Error ? err.message : String(err))}`
  }
}
