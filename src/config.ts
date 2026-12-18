// Transactional user config loader (~/.omp/agent/safety-judge.json), regex/footgun validator, diff formatter, and atomic saver.
import { createHash } from "node:crypto"
import { chmodSync, existsSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { isAbsolute } from "node:path"
import { appendAuditLog } from "./audit.ts"
import {
  expandHome,
  getLinkedWorktreeRoots,
  isBroadSystemRoot,
  isImmutableProtectedPath,
  isWithinRoot,
  resolveLexical,
  resolveRealTarget,
} from "./paths.ts"
import { BASE_SAFE_TEMP_ROOTS, BASH_RISK_RULES, PROFILES } from "./profiles.ts"
import { redactSecrets } from "./redact.ts"
import {
  CONFIG_PATH,
  DEFAULT_JUDGE_TIMEOUT_MS,
  MAX_CUSTOM_REGEX_CHARS,
  MAX_CUSTOM_RULES,
  MAX_POLICY_NOTES_CHARS,
  getCliAddDirs,
  readMergedOmpSettings,
  type CompiledExtraProtected,
  type ProfileName,
  type ResolvedPolicy,
  type RiskRule,
  type SafetyJudgeUserConfig,
} from "./types.ts"

let sessionProfileOverride: ProfileName | null = null
let policyCache: { mtimeMs: number; exists: boolean; policy: ResolvedPolicy } | null = null
let lastValidPolicy: ResolvedPolicy | null = null
let lastValidFromFile = false
let lastLoggedConfigError = ""

export function setSessionProfileOverride(profile: ProfileName | null): void {
  sessionProfileOverride = profile
}

export function clearPolicyCache(): void {
  policyCache = null
}

export const FORBIDDEN_TRUSTED_TOOL_PREFIXES = new Set([
  "bash",
  "write",
  "edit",
  "ast_edit",
  "eval",
  "python",
  "node",
  "sh",
  "github",
  "gitlab",
  "manage_skill",
])
export const FORBIDDEN_READONLY_BINS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "fish",
  "rm",
  "unlink",
  "mv",
  "cp",
  "tee",
  "install",
  "ln",
  "chmod",
  "chown",
  "chflags",
  "truncate",
  "shred",
  "dd",
  "sudo",
  "su",
  "doas",
  "eval",
  "exec",
  "xargs",
  "python",
  "python2",
  "python3",
  "node",
  "bun",
  "deno",
  "ruby",
  "perl",
  "php",
  "osascript",
  "curl",
  "wget",
  "ssh",
  "scp",
  "sftp",
  "rsync",
  "docker",
  "docker-compose",
  "git",
  "kubectl",
  "terraform",
  "launchctl",
  "systemctl",
])

export function hasSuspiciousNestedQuantifier(pattern: string): boolean {
  // Reject classic catastrophic-backtracking constructs like `([a-z]+)+`, `(a*)*`, `(a|aa)+`
  if (/\([^)]*[+*?]\s*[^)]*\)[+*{]/.test(pattern)) return true
  if (/\([^)]*\|[^)]*\)[+*{]/.test(pattern)) return true
  if (/(\[[^\]]+\]|\\.)[+*]\s*\1[+*]/.test(pattern)) return true
  return false
}

export function compileSafeUserRegex(pattern: string, flags = "i", label = "pattern"): { regex?: RegExp; error?: string } {
  if (typeof pattern !== "string" || !pattern.trim()) return { error: `${label}: empty regex` }
  if (pattern.length > MAX_CUSTOM_REGEX_CHARS) return { error: `${label}: exceeds ${MAX_CUSTOM_REGEX_CHARS} chars` }
  if (hasSuspiciousNestedQuantifier(pattern)) return { error: `${label}: rejected nested-quantifier ReDoS pattern` }
  try {
    return { regex: new RegExp(pattern, flags) }
  } catch (err) {
    return { error: `${label}: invalid regex (${err instanceof Error ? err.message : String(err)})` }
  }
}

export function escapeRegExpLiteral(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

export function compileExtraProtectedEntry(raw: string): { compiled?: CompiledExtraProtected; error?: string } {
  const s = raw.trim()
  if (!s) return { error: "empty extraProtectedPaths entry" }
  if (s.length > MAX_CUSTOM_REGEX_CHARS) return { error: `extraProtectedPaths entry exceeds ${MAX_CUSTOM_REGEX_CHARS} chars` }

  // Unambiguous regex syntax: explicit `re:<pattern>` OR leading `^` (backwards-compatible with `^/boot/`).
  // Plain paths like `/srv/prod-secrets/`, `/srv/prod-secrets`, or `~/.kube/` are always literal directory/file prefixes.
  if (s.startsWith("re:") || s.startsWith("^")) {
    const body = s.startsWith("re:") ? s.slice(3).trim() : s
    if (!body) return { error: `extraProtectedPaths(${s}): empty regex body` }
    const res = compileSafeUserRegex(body, "i", `extraProtectedPaths(${s})`)
    if (!res.regex) return { error: res.error }
    const tokenBody = body.startsWith("^") ? `(?:^|[\\s'"\`=(:])${body.slice(1)}` : body
    const tokRes = compileSafeUserRegex(tokenBody, "i", `extraProtectedPaths-token(${s})`)
    if (!tokRes.regex) return { error: tokRes.error }
    const label = body.replace(/^\^/, "").slice(0, 48)
    return { compiled: { raw: s, label, pathPat: res.regex, tokenPat: tokRes.regex } }
  }

  const expanded = expandHome(s)
  const norm = expanded.length > 1 ? expanded.replace(/\/+$/, "") : expanded
  const esc = escapeRegExpLiteral(norm)
  const pathPat = norm === "/" ? /^\/.*$/i : new RegExp(`^${esc}(?:\\/|$)`, "i")
  const tokenPat = norm === "/" ? /(?:^|[\s'"`=(:])\//i : new RegExp(`(?:^|[\\s'"\`=(:])${esc}(?:\\/|$|[\\s'"\`;|&)])`, "i")
  return { compiled: { raw: s, label: s, pathPat, tokenPat } }
}

export function buildPolicyGeneration(payload: unknown): string {
  return createHash("sha256").update(JSON.stringify(payload)).digest("hex").slice(0, 12)
}

export function buildDefaultPolicy(profileName: ProfileName = "balanced", forceManualAllRisky = false, configError?: string): ResolvedPolicy {
  const profile = PROFILES[profileName]
  const base: ResolvedPolicy = {
    profile,
    profileName,
    policyGeneration: buildPolicyGeneration({ profileName, forceManualAllRisky, default: true }),
    forceManualAllRisky,
    configError,
    judgeSource: "omp-role",
    localOnly: false,
    allowChatFallback: false,
    minAllowProbability: profile.minAllowProbability,
    timeoutMs: DEFAULT_JUDGE_TIMEOUT_MS,
    extraProtected: [],
    extraSafeTempRoots: [],
    trustedToolPrefixes: [],
    extraReadOnlyBins: new Set(),
    extraRiskRules: [],
  }
  return base
}

export function validateAndCompileUserConfig(rawObj: unknown): { policy?: ResolvedPolicy; errors: string[] } {
  const errors: string[] = []
  if (typeof rawObj !== "object" || rawObj === null || Array.isArray(rawObj)) {
    return { errors: ["Config root must be a JSON object"] }
  }
  const obj = rawObj as Record<string, unknown>
  const allowedTopKeys = new Set([
    "version",
    "profile",
    "judge",
    "extraProtectedPaths",
    "extraSafeTempRoots",
    "trustedToolPrefixes",
    "extraReadOnlyBins",
    "extraRiskRules",
    "extraPolicyNotes",
  ])
  for (const k of Object.keys(obj)) {
    if (!allowedTopKeys.has(k)) errors.push(`Unknown config key: "${k}"`)
  }
  if (obj.version !== undefined && obj.version !== 1) {
    errors.push(`Unsupported config version: ${String(obj.version)} (expected 1)`)
  }

  let profileName: ProfileName = "balanced"
  if (obj.profile !== undefined) {
    if (obj.profile === "relaxed" || obj.profile === "balanced" || obj.profile === "strict") {
      profileName = obj.profile
    } else {
      errors.push(`Invalid profile: "${String(obj.profile)}" (expected relaxed | balanced | strict)`)
    }
  }
  const profile = PROFILES[profileName]

  let judgeSource: "omp-role" | "custom" = "omp-role"
  let judgeModelOverride: string | undefined
  let localOnly = false
  let allowChatFallback = false
  let minAllowProbability = profile.minAllowProbability
  let timeoutMs = DEFAULT_JUDGE_TIMEOUT_MS

  if (obj.judge !== undefined) {
    if (typeof obj.judge !== "object" || obj.judge === null || Array.isArray(obj.judge)) {
      errors.push("judge must be an object")
    } else {
      const j = obj.judge as Record<string, unknown>
      const allowedJudgeKeys = new Set(["source", "model", "localOnly", "allowChatFallback", "minAllowProbability", "timeoutMs"])
      for (const k of Object.keys(j)) {
        if (!allowedJudgeKeys.has(k)) errors.push(`Unknown judge key: "${k}"`)
      }
      if (j.source !== undefined) {
        if (j.source === "omp-role" || j.source === "custom") judgeSource = j.source
        else errors.push(`Invalid judge.source: "${String(j.source)}"`)
      }
      if (j.model !== undefined) {
        if (typeof j.model === "string" && j.model.trim()) judgeModelOverride = j.model.trim()
        else errors.push("judge.model must be a non-empty string")
      }
      if (judgeSource === "custom" && !judgeModelOverride) {
        errors.push('judge.source="custom" requires judge.model (e.g. "lm-studio/h2o-lightning-4b")')
      }
      if (j.localOnly !== undefined) {
        if (typeof j.localOnly === "boolean") localOnly = j.localOnly
        else errors.push("judge.localOnly must be boolean")
      }
      if (j.allowChatFallback !== undefined) {
        if (typeof j.allowChatFallback === "boolean") allowChatFallback = j.allowChatFallback
        else errors.push("judge.allowChatFallback must be boolean")
      }
      if (j.minAllowProbability !== undefined) {
        if (typeof j.minAllowProbability === "number" && Number.isFinite(j.minAllowProbability) && j.minAllowProbability >= 0.5 && j.minAllowProbability <= 0.99) {
          // Never allow a config threshold weaker than the selected profile's floor (matches session profile switching)
          minAllowProbability = Math.max(j.minAllowProbability, profile.minAllowProbability)
        } else {
          errors.push("judge.minAllowProbability must be a number in [0.50, 0.99]")
        }
      }
      if (j.timeoutMs !== undefined) {
        if (typeof j.timeoutMs === "number" && Number.isFinite(j.timeoutMs) && j.timeoutMs >= 2_000 && j.timeoutMs <= 60_000) {
          timeoutMs = Math.round(j.timeoutMs)
        } else {
          errors.push("judge.timeoutMs must be a number in [2000, 60000]")
        }
      }
    }
  }

  const extraProtected: CompiledExtraProtected[] = []
  if (obj.extraProtectedPaths !== undefined) {
    if (!Array.isArray(obj.extraProtectedPaths) || obj.extraProtectedPaths.length > MAX_CUSTOM_RULES) {
      errors.push(`extraProtectedPaths must be an array of at most ${MAX_CUSTOM_RULES} strings`)
    } else {
      for (const item of obj.extraProtectedPaths) {
        if (typeof item !== "string") {
          errors.push("extraProtectedPaths entries must be strings")
          continue
        }
        const res = compileExtraProtectedEntry(item)
        if (res.compiled) extraProtected.push(res.compiled)
        else if (res.error) errors.push(res.error)
      }
    }
  }

  const extraSafeTempRoots: string[] = []
  if (obj.extraSafeTempRoots !== undefined) {
    if (!Array.isArray(obj.extraSafeTempRoots) || obj.extraSafeTempRoots.length > 16) {
      errors.push("extraSafeTempRoots must be an array of at most 16 path strings")
    } else {
      for (const item of obj.extraSafeTempRoots) {
        if (typeof item !== "string" || !item.trim()) {
          errors.push("extraSafeTempRoots entries must be non-empty strings")
          continue
        }
        const expanded = expandHome(item.trim())
        if (!isAbsolute(expanded)) {
          errors.push(`extraSafeTempRoots("${item}") must be an absolute path`)
          continue
        }
        const real = resolveRealTarget(expanded, homedir())
        if (isBroadSystemRoot(real, homedir()) || isImmutableProtectedPath(real, homedir())) {
          errors.push(`extraSafeTempRoots("${item}") is too broad or protected`)
          continue
        }
        extraSafeTempRoots.push(real)
      }
    }
  }

  const trustedToolPrefixes: string[] = []
  if (obj.trustedToolPrefixes !== undefined) {
    if (!Array.isArray(obj.trustedToolPrefixes) || obj.trustedToolPrefixes.length > 16) {
      errors.push("trustedToolPrefixes must be an array of at most 16 strings")
    } else {
      for (const item of obj.trustedToolPrefixes) {
        if (typeof item !== "string" || item.trim().length < 4) {
          errors.push(`trustedToolPrefixes("${String(item)}") must be at least 4 characters`)
          continue
        }
        const pref = item.trim()
        const lower = pref.toLowerCase()
        if (FORBIDDEN_TRUSTED_TOOL_PREFIXES.has(lower) || [...FORBIDDEN_TRUSTED_TOOL_PREFIXES].some((f) => f.startsWith(lower))) {
          errors.push(`trustedToolPrefixes("${pref}") cannot exempt core tools`)
          continue
        }
        trustedToolPrefixes.push(pref)
      }
    }
  }

  const extraReadOnlyBins = new Set<string>()
  if (obj.extraReadOnlyBins !== undefined) {
    if (!Array.isArray(obj.extraReadOnlyBins) || obj.extraReadOnlyBins.length > 32) {
      errors.push("extraReadOnlyBins must be an array of at most 32 entries")
    } else {
      for (const item of obj.extraReadOnlyBins) {
        if (typeof item !== "string" || !/^[A-Za-z0-9._-]+(?::[A-Za-z0-9._ -]{1,40})?$/.test(item.trim())) {
          errors.push(`extraReadOnlyBins("${String(item)}") must be "bin" or "bin:subcommand"`)
          continue
        }
        const normalized = item.trim().toLowerCase().replace(/\s+/g, " ")
        const [binPart, subPart] = normalized.split(":")
        if (FORBIDDEN_READONLY_BINS.has(binPart)) {
          errors.push(`extraReadOnlyBins("${item}") cannot mark a shell/interpreter/mutator read-only`)
          continue
        }
        if (subPart !== undefined) {
          const subTokens = subPart.trim().split(" ").filter(Boolean)
          if (subTokens.length === 0 || subTokens.length > 2) {
            errors.push(`extraReadOnlyBins("${item}") supports 1 or 2 subcommand tokens`)
            continue
          }
          extraReadOnlyBins.add(`${binPart}:${subTokens.join(" ")}`)
        } else {
          extraReadOnlyBins.add(binPart)
        }
      }
    }
  }

  const extraRiskRules: RiskRule[] = []
  const seenIds = new Set<string>(BASH_RISK_RULES.map((r) => r.id))
  const allowedRuleKeys = new Set(["id", "label", "pattern", "blockHeadless", "forceAsk"])
  if (obj.extraRiskRules !== undefined) {
    if (!Array.isArray(obj.extraRiskRules) || obj.extraRiskRules.length > MAX_CUSTOM_RULES) {
      errors.push(`extraRiskRules must be an array of at most ${MAX_CUSTOM_RULES} rules`)
    } else {
      for (const item of obj.extraRiskRules) {
        if (typeof item !== "object" || item === null || Array.isArray(item)) {
          errors.push("extraRiskRules entry must be an object")
          continue
        }
        const r = item as Record<string, unknown>
        for (const rk of Object.keys(r)) {
          if (!allowedRuleKeys.has(rk)) errors.push(`extraRiskRules unknown key: "${rk}"`)
        }
        if (r.blockHeadless !== undefined && typeof r.blockHeadless !== "boolean") {
          errors.push(`extraRiskRules("${String(r.id ?? "")}") blockHeadless must be boolean`)
        }
        if (r.forceAsk !== undefined && typeof r.forceAsk !== "boolean") {
          errors.push(`extraRiskRules("${String(r.id ?? "")}") forceAsk must be boolean`)
        }
        const id = typeof r.id === "string" ? r.id.trim() : ""
        const label = typeof r.label === "string" ? r.label.trim() : ""
        const pattern = typeof r.pattern === "string" ? r.pattern : ""
        if (!id || !/^[a-z0-9][a-z0-9._-]{1,47}$/i.test(id)) {
          errors.push(`extraRiskRules invalid id: "${id}"`)
          continue
        }
        if (seenIds.has(id)) {
          errors.push(`extraRiskRules duplicate id: "${id}"`)
          continue
        }
        if (!label || label.length > 80) {
          errors.push(`extraRiskRules("${id}") needs a label (1..80 chars)`)
          continue
        }
        const compiled = compileSafeUserRegex(pattern, "i", `extraRiskRules("${id}")`)
        if (!compiled.regex) {
          errors.push(compiled.error ?? `extraRiskRules("${id}") invalid regex`)
          continue
        }
        seenIds.add(id)
        extraRiskRules.push({
          id,
          label,
          pattern: compiled.regex,
          blockHeadless: r.blockHeadless === true,
          forceAsk: r.forceAsk === true,
        })
      }
    }
  }

  let extraPolicyNotes: string | undefined
  if (obj.extraPolicyNotes !== undefined) {
    if (typeof obj.extraPolicyNotes !== "string") {
      errors.push("extraPolicyNotes must be a string")
    } else if (obj.extraPolicyNotes.trim().length > MAX_POLICY_NOTES_CHARS) {
      errors.push(`extraPolicyNotes exceeds ${MAX_POLICY_NOTES_CHARS} chars`)
    } else if (obj.extraPolicyNotes.trim()) {
      extraPolicyNotes = obj.extraPolicyNotes.trim()
    }
  }

  if (errors.length > 0) return { errors }

  const normalizedUserConfig: SafetyJudgeUserConfig = obj as SafetyJudgeUserConfig
  const policyGeneration = buildPolicyGeneration({
    profileName,
    judgeSource,
    judgeModelOverride,
    localOnly,
    allowChatFallback,
    minAllowProbability,
    timeoutMs,
    extraProtected: extraProtected.map((e) => e.raw),
    extraSafeTempRoots,
    trustedToolPrefixes,
    extraReadOnlyBins: [...extraReadOnlyBins].sort(),
    extraRiskRules: extraRiskRules.map((r) => ({
      id: r.id,
      label: r.label,
      pattern: r.pattern.source,
      blockHeadless: Boolean(r.blockHeadless),
      forceAsk: Boolean(r.forceAsk),
    })),
    extraPolicyNotes,
  })

  return {
    errors: [],
    policy: {
      profile,
      profileName,
      policyGeneration,
      forceManualAllRisky: false,
      judgeSource,
      judgeModelOverride,
      localOnly,
      allowChatFallback,
      minAllowProbability,
      timeoutMs,
      extraProtected,
      extraSafeTempRoots,
      trustedToolPrefixes,
      extraReadOnlyBins,
      extraRiskRules,
      extraPolicyNotes,
      rawUserConfig: normalizedUserConfig,
    },
  }
}

export function applySessionProfileOverride(base: ResolvedPolicy): ResolvedPolicy {
  if (!sessionProfileOverride || sessionProfileOverride === base.profileName) return base
  const profile = PROFILES[sessionProfileOverride]
  // Only adjust threshold to the new profile's default if user hadn't explicitly overridden it
  const explicitMin = base.rawUserConfig?.judge?.minAllowProbability
  const minAllowProbability =
    typeof explicitMin === "number" ? Math.max(explicitMin, profile.minAllowProbability) : profile.minAllowProbability
  return {
    ...base,
    profile,
    profileName: sessionProfileOverride,
    minAllowProbability,
    policyGeneration: buildPolicyGeneration({ base: base.policyGeneration, sessionProfileOverride }),
  }
}

export function getActivePolicy(): ResolvedPolicy {
  try {
    if (!existsSync(CONFIG_PATH)) {
      if (lastValidFromFile && lastValidPolicy) {
        return handleInvalidPolicyLoad(0, `${CONFIG_PATH} disappeared after loading — keeping previous valid policy`)
      }
      if (!policyCache || policyCache.exists) {
        const def = buildDefaultPolicy("balanced")
        policyCache = { mtimeMs: 0, exists: false, policy: def }
        lastValidPolicy = def
      }
      return applySessionProfileOverride(policyCache.policy)
    }
    const st = statSync(CONFIG_PATH)
    if (policyCache && policyCache.exists && policyCache.mtimeMs === st.mtimeMs) {
      return applySessionProfileOverride(policyCache.policy)
    }
    const rawText = readFileSync(CONFIG_PATH, "utf8")
    let parsed: unknown
    try {
      parsed = JSON.parse(rawText)
    } catch (err) {
      const msg = `Invalid JSON in ${CONFIG_PATH}: ${err instanceof Error ? err.message : String(err)}`
      return handleInvalidPolicyLoad(st.mtimeMs, msg)
    }
    const res = validateAndCompileUserConfig(parsed)
    if (!res.policy) {
      const msg = `Invalid ${CONFIG_PATH}: ${res.errors.join("; ")}`
      return handleInvalidPolicyLoad(st.mtimeMs, msg)
    }
    policyCache = { mtimeMs: st.mtimeMs, exists: true, policy: res.policy }
    lastValidPolicy = res.policy
    lastValidFromFile = true
    lastLoggedConfigError = ""
    return applySessionProfileOverride(res.policy)
  } catch (err) {
    const msg = `Failed to read ${CONFIG_PATH}: ${err instanceof Error ? err.message : String(err)}`
    return handleInvalidPolicyLoad(0, msg)
  }
}

export function handleInvalidPolicyLoad(mtimeMs: number, errorMsg: string): ResolvedPolicy {
  if (lastLoggedConfigError !== errorMsg) {
    lastLoggedConfigError = errorMsg
    appendAuditLog({ event: "config_error", error: redactSecrets(errorMsg) })
  }
  // Transactional behavior: keep the previously accepted valid policy if one exists;
  // on cold start with a broken config file, fail closed to strict + manual review (NEVER downgrade to stock balanced).
  const fallback: ResolvedPolicy = lastValidPolicy
    ? { ...lastValidPolicy, configError: errorMsg }
    : buildDefaultPolicy("strict", true, errorMsg)
  policyCache = { mtimeMs, exists: existsSync(CONFIG_PATH), policy: fallback }
  return applySessionProfileOverride(fallback)
}

export function saveUserConfigAtomic(rawObj: SafetyJudgeUserConfig): boolean {
  try {
    const payload = JSON.stringify(rawObj, null, 2) + "\n"
    const tmpPath = `${CONFIG_PATH}.tmp.${process.pid}`
    writeFileSync(tmpPath, payload, { mode: 0o600 })
    chmodSync(tmpPath, 0o600)
    renameSync(tmpPath, CONFIG_PATH)
    chmodSync(CONFIG_PATH, 0o600)
    policyCache = null
    return true
  } catch {
    return false
  }
}

export function formatPolicyDiff(cur: ResolvedPolicy, next: ResolvedPolicy): string {
  const lines: string[] = []
  const diffVal = (name: string, a: unknown, b: unknown) => {
    const sa = JSON.stringify(a)
    const sb = JSON.stringify(b)
    if (sa !== sb) lines.push(`• ${name}: ${sa} → ${sb}`)
  }
  diffVal("profile", cur.profileName, next.profileName)
  diffVal("judge.source", cur.judgeSource, next.judgeSource)
  diffVal("judge.model", cur.judgeModelOverride ?? "(from OMP modelRoles.judge)", next.judgeModelOverride ?? "(from OMP modelRoles.judge)")
  diffVal("judge.localOnly", cur.localOnly, next.localOnly)
  diffVal("judge.allowChatFallback", cur.allowChatFallback, next.allowChatFallback)
  diffVal("judge.minAllowProbability", cur.minAllowProbability, next.minAllowProbability)
  diffVal("judge.timeoutMs", cur.timeoutMs, next.timeoutMs)
  diffVal(
    "extraProtectedPaths",
    cur.extraProtected.map((e) => e.raw),
    next.extraProtected.map((e) => e.raw),
  )
  diffVal("extraSafeTempRoots", cur.extraSafeTempRoots, next.extraSafeTempRoots)
  diffVal("trustedToolPrefixes", cur.trustedToolPrefixes, next.trustedToolPrefixes)
  diffVal("extraReadOnlyBins", [...cur.extraReadOnlyBins].sort(), [...next.extraReadOnlyBins].sort())
  const fmtRule = (r: RiskRule) => ({
    id: r.id,
    label: r.label,
    pattern: r.pattern.source,
    blockHeadless: Boolean(r.blockHeadless),
    forceAsk: Boolean(r.forceAsk),
  })
  diffVal("extraRiskRules", cur.extraRiskRules.map(fmtRule), next.extraRiskRules.map(fmtRule))
  diffVal("extraPolicyNotes", cur.extraPolicyNotes ?? "", next.extraPolicyNotes ?? "")
  return lines.length > 0 ? lines.join("\n") : "(no effective policy changes)"
}

export function extractLiveAdditionalDirs(
  sessionManager?: { getHeader?: () => { additionalDirectories?: unknown } | null },
): string[] | undefined {
  if (typeof sessionManager?.getHeader !== "function") return undefined
  try {
    const header = sessionManager.getHeader()
    if (!header || typeof header !== "object") return undefined
    if (!Array.isArray(header.additionalDirectories)) return []
    return header.additionalDirectories.filter((d): d is string => typeof d === "string" && d.trim().length > 0)
  } catch {
    return undefined
  }
}

export function getAdditionalWorkspaceRoots(
  cwd: string,
  policy = getActivePolicy(),
  liveSessionDirs?: readonly string[],
): string[] {
  const candidates =
    liveSessionDirs !== undefined
      ? [...liveSessionDirs]
      : [...getCliAddDirs(), ...readMergedOmpSettings().additionalDirectories]
  if (candidates.length === 0) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const dir of candidates) {
    const real = resolveRealTarget(dir, cwd)
    if (seen.has(real)) continue
    if (isBroadSystemRoot(real, cwd) || isProtectedPath(real, cwd, policy)) continue
    seen.add(real)
    out.push(real)
  }
  return out
}

export function isInsideWorkspaceOrTemp(
  targetPath: string,
  cwd: string,
  policy = getActivePolicy(),
  liveSessionDirs?: readonly string[],
): boolean {
  for (const tempRoot of BASE_SAFE_TEMP_ROOTS) {
    if (isWithinRoot(targetPath, cwd, tempRoot)) return true
  }
  for (const extraRoot of policy.extraSafeTempRoots) {
    if (isWithinRoot(targetPath, cwd, extraRoot)) return true
  }
  for (const addedRoot of getAdditionalWorkspaceRoots(cwd, policy, liveSessionDirs)) {
    if (isWithinRoot(targetPath, cwd, addedRoot)) return true
  }
  const roots = getLinkedWorktreeRoots(cwd, false)
  for (const root of roots) {
    if (isWithinRoot(targetPath, cwd, root)) return true
  }
  // If missed on a cached worktree list, refresh once (handles newly created git worktrees)
  const refreshed = getLinkedWorktreeRoots(cwd, true)
  if (refreshed.length !== roots.length) {
    for (const root of refreshed) {
      if (isWithinRoot(targetPath, cwd, root)) return true
    }
  }
  return false
}

export function isProtectedPath(targetPath: string, cwd: string, policy = getActivePolicy()): boolean {
  if (isImmutableProtectedPath(targetPath, cwd)) return true
  const lex = resolveLexical(targetPath, cwd)
  const real = resolveRealTarget(targetPath, cwd)
  if (policy.profile.extraProtectedPaths.some((p) => p.pattern.test(lex) || p.pattern.test(real))) return true
  if (policy.extraProtected.some((p) => p.pathPat.test(lex) || p.pathPat.test(real))) return true
  return false
}
