// Turn-, 15-minute timed-, and workspace-persistent scoped approval grants.
import {
  chmodSync,
  closeSync,
  existsSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs"
import { getActivePolicy } from "./config.ts"
import { getLinkedWorktreeRoots, resolveRealTarget } from "./paths.ts"
import {
  GRANTS_PATH,
  TIMED_GRANT_MS,
  type ApprovalGrant,
  type GrantCandidate,
  type GrantDuration,
  type ResolvedPolicy,
} from "./types.ts"

const turnGrants = new Map<string, ApprovalGrant>()
const timedGrants = new Map<string, ApprovalGrant>()
let lastSeenPolicyGeneration = ""
let persistentGrantsCache: { mtimeMs: number; grants: Map<string, ApprovalGrant> } | null = null
const revokedPersistentKeys = new Set<string>()

export function clearTurnGrants(): void {
  turnGrants.clear()
}

export function clearMemoryGrants(): number {
  const n = turnGrants.size + timedGrants.size
  turnGrants.clear()
  timedGrants.clear()
  return n
}

export function getActiveGrantCount(policy: ResolvedPolicy): number {
  pruneExpiredTimedGrants()
  const persistCount = policy.profile.allowAlwaysGrants ? loadPersistentGrants().size : 0
  return turnGrants.size + timedGrants.size + persistCount
}

function withPersistentGrantsLock<T>(fn: () => T): { ok: true; value: T } | { ok: false } {
  const lockPath = `${GRANTS_PATH}.lock`
  const token = `${process.pid}:${Date.now()}:${Math.random().toString(36).slice(2, 10)}`
  const deadline = Date.now() + 250
  let fd: number | null = null
  while (fd === null) {
    try {
      fd = openSync(lockPath, "wx", 0o600)
      writeSync(fd, `${token}\n`)
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code
      if (code !== "EEXIST") return { ok: false }
      // Never steal or unlink another process's lockfile; fail closed cleanly on contention past the bounded wait window
      if (Date.now() >= deadline) return { ok: false }
      const waitUntil = Date.now() + 10
      while (Date.now() < waitUntil) {
        // bounded sync wait on rare concurrent persistent grant write
      }
    }
  }
  try {
    return { ok: true, value: fn() }
  } finally {
    try {
      closeSync(fd)
    } catch {
      // ignore
    }
    try {
      unlinkSync(lockPath)
    } catch {
      // ignore
    }
  }
}

export function revokePersistentGrantKeys(targetKeys: string[]): { clearedPersist: number; persistFailed: boolean } {
  for (const k of targetKeys) {
    revokedPersistentKeys.add(k)
  }
  const locked = withPersistentGrantsLock(() => {
    persistentGrantsCache = null
    const freshPersistent = new Map(loadPersistentGrants())
    for (const k of targetKeys) {
      freshPersistent.delete(k)
    }
    return savePersistentGrants(freshPersistent)
  })
  if (locked.ok && locked.value) {
    return { clearedPersist: targetKeys.length, persistFailed: false }
  }
  return { clearedPersist: 0, persistFailed: true }
}

export function makeGrantKey(workspace: string, tool: string, scopeId: string): string {
  return `${workspace}::${tool}::${scopeId}`
}

export function loadPersistentGrants(): Map<string, ApprovalGrant> {
  try {
    if (!existsSync(GRANTS_PATH)) {
      persistentGrantsCache = { mtimeMs: 0, grants: new Map() }
      return persistentGrantsCache.grants
    }
    const st = statSync(GRANTS_PATH)
    if (persistentGrantsCache && persistentGrantsCache.mtimeMs === st.mtimeMs) {
      return persistentGrantsCache.grants
    }
    const raw = JSON.parse(readFileSync(GRANTS_PATH, "utf8")) as { grants?: ApprovalGrant[] }
    const map = new Map<string, ApprovalGrant>()
    if (Array.isArray(raw?.grants)) {
      for (const g of raw.grants) {
        if (
          g &&
          typeof g.key === "string" &&
          typeof g.workspace === "string" &&
          typeof g.tool === "string" &&
          typeof g.scopeId === "string" &&
          typeof g.label === "string" &&
          g.duration === "always"
        ) {
          map.set(g.key, g)
        }
      }
    }
    persistentGrantsCache = { mtimeMs: st.mtimeMs, grants: map }
    return map
  } catch {
    // Fail closed to empty grant set if file is unreadable or malformed
    return new Map()
  }
}


export function savePersistentGrants(map: Map<string, ApprovalGrant>): boolean {
  try {
    const payload = JSON.stringify({ version: 1, grants: [...map.values()] }, null, 2) + "\n"
    const tmpPath = `${GRANTS_PATH}.tmp.${process.pid}`
    writeFileSync(tmpPath, payload, { mode: 0o600 })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, GRANTS_PATH)
    chmodSync(GRANTS_PATH, 0o600)
    const st = statSync(GRANTS_PATH)
    persistentGrantsCache = { mtimeMs: st.mtimeMs, grants: new Map(map) }
    return true
  } catch {
    return false
  }
}

export function pruneExpiredTimedGrants(now = Date.now()): void {
  for (const [k, g] of timedGrants) {
    if (typeof g.expiresAt === "number" && g.expiresAt <= now) {
      timedGrants.delete(k)
    }
  }
}

export function syncGrantPolicyGeneration(policy: ResolvedPolicy): void {
  if (lastSeenPolicyGeneration && lastSeenPolicyGeneration !== policy.policyGeneration) {
    turnGrants.clear()
    timedGrants.clear()
  }
  lastSeenPolicyGeneration = policy.policyGeneration
}

export function findActiveGrant(candidate: GrantCandidate, cwd: string, policy = getActivePolicy()): ApprovalGrant | undefined {
  syncGrantPolicyGeneration(policy)
  if (policy.forceManualAllRisky) return undefined
  const now = Date.now()
  pruneExpiredTimedGrants(now)
  const persistent = policy.profile.allowAlwaysGrants ? loadPersistentGrants() : new Map<string, ApprovalGrant>()
  const candidateWorkspaces = new Set<string>([
    candidate.workspace,
    ...getLinkedWorktreeRoots(cwd).map((r) => resolveRealTarget(r, cwd)),
  ])
  for (const ws of candidateWorkspaces) {
    const key = makeGrantKey(ws, candidate.tool, candidate.scopeId)
    if (revokedPersistentKeys.has(key)) continue
    const hit = turnGrants.get(key) ?? timedGrants.get(key) ?? persistent.get(key)
    if (!hit) continue
    if (hit.duration === "always" && !policy.profile.allowAlwaysGrants) continue
    return hit
  }
  return undefined
}

export function addApprovalGrant(
  candidate: GrantCandidate,
  duration: GrantDuration,
  policy = getActivePolicy(),
): { grant: ApprovalGrant; persisted: boolean } {
  const effectiveDuration: GrantDuration = duration === "always" && !policy.profile.allowAlwaysGrants ? "timed" : duration
  const now = Date.now()
  const key = makeGrantKey(candidate.workspace, candidate.tool, candidate.scopeId)
  revokedPersistentKeys.delete(key)
  const grant: ApprovalGrant = {
    key,
    workspace: candidate.workspace,
    tool: candidate.tool,
    scopeId: candidate.scopeId,
    label: candidate.label,
    duration: effectiveDuration,
    createdAt: now,
    expiresAt: effectiveDuration === "timed" ? now + TIMED_GRANT_MS : undefined,
    policyGeneration: policy.policyGeneration,
  }
  if (effectiveDuration === "turn") {
    turnGrants.set(key, grant)
    return { grant, persisted: true }
  }
  if (effectiveDuration === "timed") {
    timedGrants.set(key, grant)
    return { grant, persisted: true }
  }
  const locked = withPersistentGrantsLock(() => {
    persistentGrantsCache = null
    const persistent = new Map(loadPersistentGrants())
    persistent.set(key, grant)
    return savePersistentGrants(persistent)
  })
  const persisted = locked.ok && locked.value
  return { grant, persisted }
}

export function formatGrantsSummary(cwd: string): string {
  const now = Date.now()
  pruneExpiredTimedGrants(now)
  const persistent = loadPersistentGrants()
  const wsRoots = new Set(getLinkedWorktreeRoots(cwd).map((r) => resolveRealTarget(r, cwd)))
  const lines: string[] = []

  for (const g of turnGrants.values()) {
    lines.push(`[turn]   ${g.label}`)
  }
  for (const g of timedGrants.values()) {
    const mins = Math.max(1, Math.ceil(((g.expiresAt ?? now) - now) / 60_000))
    lines.push(`[${mins}m left] ${g.label}`)
  }
  let otherWsCount = 0
  for (const g of persistent.values()) {
    if (wsRoots.has(g.workspace)) {
      lines.push(`[always] ${g.label}`)
    } else {
      otherWsCount++
    }
  }
  if (otherWsCount > 0) {
    lines.push(`(+ ${otherWsCount} persistent grant${otherWsCount === 1 ? "" : "s"} in other workspaces)`)
  }
  return lines.length > 0 ? lines.join("\n") : "No active safety-judge grants for this workspace."
}
