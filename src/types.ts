// Shared types, constants, OMP agent-dir/overlay resolution, version reporting, and self-extension root detection.
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs"
import { homedir } from "node:os"
import { basename, delimiter, dirname, isAbsolute, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"


export const DEFAULT_JUDGE_TIMEOUT_MS = 15_000
export const TIMED_GRANT_MS = 15 * 60 * 1000
export const MAX_PRIOR_USER_MSGS = 2
export const MAX_CURRENT_MSG_CHARS = 600
export const MAX_PRIOR_MSG_CHARS = 220
export const MAX_PROPOSAL_CHARS = 1_200
export const MAX_SHORT_CONFIRM_CHARS = 400
export const MAX_AGENT_THINKING_CHARS = 400
export const MAX_DELEGATED_TASK_CHARS = 400
export const MAX_EDIT_PREVIEW_CHARS = 240
export const MAX_RECENT_ACTIONS = 5
export const MAX_TRACKED_ARTIFACTS = 64
export const MAX_PENDING_CALLS = 128
export const MAX_INPUT_CHARS = 16_000
export const MAX_AUDIT_LOG_BYTES = 5 * 1024 * 1024
export const MAX_CUSTOM_REGEX_CHARS = 512
export const MAX_CUSTOM_RULES = 32
export const MAX_POLICY_NOTES_CHARS = 300
export const WORKTREE_CACHE_TTL_MS = 30_000

export function resolveAgentDir(): string {
  const direct = process.env.PI_CODING_AGENT_DIR?.trim()
  if (direct) return resolve(direct.startsWith("~/") ? join(homedir(), direct.slice(2)) : direct)
  const cfgRoot = process.env.PI_CONFIG_DIR?.trim()
  if (cfgRoot) {
    const expanded = cfgRoot.startsWith("~/") ? join(homedir(), cfgRoot.slice(2)) : cfgRoot
    // Match OMP pi-utils/src/dirs.ts: relative PI_CONFIG_DIR resolves against homedir(), not process.cwd()
    const resolvedRoot = isAbsolute(expanded) ? resolve(expanded) : resolve(homedir(), expanded)
    return join(resolvedRoot, "agent")
  }
  const profile = (process.env.OMP_PROFILE ?? process.env.PI_PROFILE)?.trim()
  if (profile && /^[A-Za-z0-9._-]+$/.test(profile)) {
    return join(homedir(), ".omp", "profiles", profile, "agent")
  }
  return join(homedir(), ".omp", "agent")
}

export const AGENT_DIR = resolveAgentDir()
export const CONFIG_PATH = join(AGENT_DIR, "safety-judge.json")
export const OMP_CONFIG_PATH = join(AGENT_DIR, "config.yml")
export const AUDIT_LOG_PATH = join(AGENT_DIR, "safety-judge.jsonl")
export const GRANTS_PATH = join(AGENT_DIR, "safety-judge-grants.json")

export function computeSelfExtensionProtectedRoots(): string[] {
  const roots = new Set<string>()
  const addWithReal = (p: string) => {
    const abs = resolve(p)
    roots.add(abs)
    try {
      roots.add(realpathSync(abs))
    } catch {
      // ignore if unreadable
    }
  }
  try {
    const selfFile = fileURLToPath(import.meta.url)
    addWithReal(selfFile)
    const dir = dirname(selfFile)
    addWithReal(dir)
    // When installed as a package (`.../omp-safety-judge/src/types.ts`), protect the entire package root
    if (basename(dir).toLowerCase() === "src") {
      addWithReal(dirname(dir))
    }
  } catch {
    // ignore if import.meta.url is non-file
  }
  return [...roots]
}

export const SELF_EXT_ROOTS = computeSelfExtensionProtectedRoots()

function expandLeadingTilde(rawPath: string): string {
  const trimmed = rawPath.trim()
  if (trimmed === "~") return homedir()
  if (trimmed.startsWith("~/")) return join(homedir(), trimmed.slice(2))
  return trimmed
}

export function resolvePackageJsonPath(): string | null {
  try {
    const selfFile = fileURLToPath(import.meta.url)
    const dir = dirname(selfFile)
    const root = basename(dir).toLowerCase() === "src" ? dirname(dir) : dir
    return join(root, "package.json")
  } catch {
    return null
  }
}

export const PACKAGE_JSON_PATH = resolvePackageJsonPath()

function readVersionFromPackageJson(pkgPath: string | null): string | null {
  if (!pkgPath) return null
  try {
    if (!existsSync(pkgPath)) return null
    const parsed = JSON.parse(readFileSync(pkgPath, "utf8")) as { version?: unknown }
    return typeof parsed?.version === "string" && parsed.version.trim() ? parsed.version.trim() : null
  } catch {
    return null
  }
}

export const EXTENSION_VERSION: string = readVersionFromPackageJson(PACKAGE_JSON_PATH) ?? "unknown"

let diskVersionCache: { path: string; mtimeMs: number; version: string | null } | null = null

export function getDiskExtensionVersion(pkgPath: string | null = PACKAGE_JSON_PATH): string | null {
  if (!pkgPath) return null
  try {
    if (!existsSync(pkgPath)) return null
    const st = statSync(pkgPath)
    if (diskVersionCache && diskVersionCache.path === pkgPath && diskVersionCache.mtimeMs === st.mtimeMs) {
      return diskVersionCache.version
    }
    const version = readVersionFromPackageJson(pkgPath)
    diskVersionCache = { path: pkgPath, mtimeMs: st.mtimeMs, version }
    return version
  } catch {
    return null
  }
}

export function getStaleExtensionNotice(
  pkgPath: string | null = PACKAGE_JSON_PATH,
  loadedVersion: string = EXTENSION_VERSION,
): string | null {
  if (!loadedVersion || loadedVersion === "unknown") return null
  const onDisk = getDiskExtensionVersion(pkgPath)
  if (!onDisk || onDisk === loadedVersion) return null
  return `loaded v${loadedVersion}, on disk v${onDisk} — restart OMP to reload`
}

export function parseProcessFlagValues(flagName: string, argv: readonly string[] = process.argv): string[] {
  const out: string[] = []
  const prefix = `${flagName}=`
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === "--") break
    if (arg === flagName) {
      const next = argv[i + 1]
      if (next !== undefined && next !== "--" && !next.startsWith("-")) {
        const trimmed = next.trim()
        if (trimmed) out.push(trimmed)
        i++
      }
      continue
    }
    if (arg.startsWith(prefix)) {
      const val = arg.slice(prefix.length).trim()
      if (val) out.push(val)
    }
  }
  return out
}

export function getLaunchBaseCwd(argv: readonly string[] = process.argv): string {
  const cwdFlags = parseProcessFlagValues("--cwd", argv)
  if (cwdFlags.length > 0) {
    const last = expandLeadingTilde(cwdFlags[cwdFlags.length - 1])
    // OMP calls chdir() into `--cwd` during startup before loading extensions, so a relative `--cwd`
    // is ALREADY reflected in `process.cwd()` (re-resolving it would produce `<cwd>/<cwd>`).
    if (isAbsolute(last)) return resolve(last)
  }
  return process.cwd()
}

export function getOmpConfigOverlayPaths(
  argv: readonly string[] = process.argv,
  env: NodeJS.ProcessEnv = process.env,
): string[] {
  const baseCwd = getLaunchBaseCwd(argv)
  const envEntries = (env.PI_CONFIG_FILES ?? "")
    .split(delimiter)
    .map((s) => s.trim())
    .filter(Boolean)
  const cliEntries = parseProcessFlagValues("--config", argv)
  const out: string[] = []
  for (const raw of [...envEntries, ...cliEntries]) {
    const expanded = expandLeadingTilde(raw)
    out.push(isAbsolute(expanded) ? resolve(expanded) : resolve(baseCwd, expanded))
  }
  return out
}

export function getCliAddDirs(argv: readonly string[] = process.argv): string[] {
  const baseCwd = getLaunchBaseCwd(argv)
  return parseProcessFlagValues("--add-dir", argv).map((raw) => {
    const expanded = expandLeadingTilde(raw)
    return isAbsolute(expanded) ? resolve(expanded) : resolve(baseCwd, expanded)
  })
}

export interface MergedOmpSettings {
  judgeSelectors: string[]
  additionalDirectories: string[]
}

let ompSettingsCache: { sig: string; settings: MergedOmpSettings } | null = null

export function clearOmpSettingsCache(): void {
  ompSettingsCache = null
}

function parseYamlObject(raw: string): Record<string, unknown> | null {
  try {
    const bunYaml = (globalThis as { Bun?: { YAML?: { parse?: (s: string) => unknown } } }).Bun?.YAML?.parse
    if (typeof bunYaml !== "function") return null
    const doc = bunYaml(raw)
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null
    return doc as Record<string, unknown>
  } catch {
    return null
  }
}

export function readMergedOmpSettings(
  argv: readonly string[] = process.argv,
  env: NodeJS.ProcessEnv = process.env,
): MergedOmpSettings {
  const files = [OMP_CONFIG_PATH, ...getOmpConfigOverlayPaths(argv, env)]
  const sigParts: string[] = []
  for (const f of files) {
    try {
      if (existsSync(f)) {
        const st = statSync(f)
        sigParts.push(`${f}:${st.mtimeMs}:${st.size}`)
      } else {
        sigParts.push(`${f}:missing`)
      }
    } catch {
      sigParts.push(`${f}:err`)
    }
  }
  const sig = sigParts.join("|")
  if (ompSettingsCache && ompSettingsCache.sig === sig) {
    return ompSettingsCache.settings
  }

  let primaryJudge: string | undefined
  let fallbackJudges: string[] = []
  let additionalDirectories: string[] = []
  const baseCwd = getLaunchBaseCwd(argv)

  for (const f of files) {
    try {
      if (!existsSync(f)) continue
      const doc = parseYamlObject(readFileSync(f, "utf8"))
      if (!doc) continue

      const modelRoles = doc.modelRoles
      if (modelRoles && typeof modelRoles === "object" && !Array.isArray(modelRoles)) {
        const mr = modelRoles as Record<string, unknown>
        if (Object.prototype.hasOwnProperty.call(mr, "judge")) {
          if (typeof mr.judge === "string" && mr.judge.trim()) primaryJudge = mr.judge.trim()
          else primaryJudge = undefined
        }
      }

      const retry = doc.retry
      if (retry && typeof retry === "object" && !Array.isArray(retry)) {
        const fc = (retry as Record<string, unknown>).fallbackChains
        if (fc && typeof fc === "object" && !Array.isArray(fc)) {
          const fco = fc as Record<string, unknown>
          if (Object.prototype.hasOwnProperty.call(fco, "judge")) {
            const val = fco.judge
            if (typeof val === "string" && val.trim()) {
              fallbackJudges = [val.trim()]
            } else if (Array.isArray(val)) {
              fallbackJudges = val
                .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
                .map((item) => item.trim())
            } else {
              fallbackJudges = []
            }
          }
        }
      }

      const workspace = doc.workspace
      if (workspace && typeof workspace === "object" && !Array.isArray(workspace)) {
        const ws = workspace as Record<string, unknown>
        if (Object.prototype.hasOwnProperty.call(ws, "additionalDirectories")) {
          const dirs = ws.additionalDirectories
          if (Array.isArray(dirs)) {
            additionalDirectories = dirs
              .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
              .map((item) => {
                const expanded = expandLeadingTilde(item)
                return isAbsolute(expanded) ? resolve(expanded) : resolve(baseCwd, expanded)
              })
          } else {
            additionalDirectories = []
          }
        }
      }
    } catch {
      // ignore unreadable overlay
    }
  }

  const judgeSelectors = [...new Set([...(primaryJudge ? [primaryJudge] : []), ...fallbackJudges])]
  const settings: MergedOmpSettings = {
    judgeSelectors,
    additionalDirectories: [...new Set(additionalDirectories)],
  }
  ompSettingsCache = { sig, settings }
  return settings
}

export type JudgeMode = "enforce" | "shadow" | "off"
export type GrantDuration = "turn" | "timed" | "always"
export type ProfileName = "relaxed" | "balanced" | "strict"

export interface ProfileSpec {
  name: ProfileName
  minAllowProbability: number
  judgeOutsideWorkspaceWrites: boolean
  allowAlwaysGrants: boolean
  blockHeadlessNonProtected: boolean
  failClosedStage2Timeout: boolean
  extraProtectedPaths: { label: string; pattern: RegExp }[]
}

export interface ExtraRiskRuleConfig {
  id: string
  label: string
  pattern: string
  blockHeadless?: boolean
  forceAsk?: boolean
}

export interface SafetyJudgeUserConfig {
  version?: number
  profile?: ProfileName
  judge?: {
    source?: "omp-role" | "custom"
    model?: string
    localOnly?: boolean
    allowChatFallback?: boolean
    minAllowProbability?: number
    timeoutMs?: number
  }
  extraProtectedPaths?: string[]
  extraSafeTempRoots?: string[]
  trustedToolPrefixes?: string[]
  extraReadOnlyBins?: string[]
  extraRiskRules?: ExtraRiskRuleConfig[]
  extraPolicyNotes?: string
}

export interface CompiledExtraProtected {
  raw: string
  label: string
  pathPat: RegExp
  tokenPat: RegExp
}

export interface ResolvedPolicy {
  profile: ProfileSpec
  profileName: ProfileName
  policyGeneration: string
  forceManualAllRisky: boolean
  configError?: string
  judgeSource: "omp-role" | "custom"
  judgeModelOverride?: string
  localOnly: boolean
  allowChatFallback: boolean
  minAllowProbability: number
  timeoutMs: number
  extraProtected: CompiledExtraProtected[]
  extraSafeTempRoots: string[]
  trustedToolPrefixes: string[]
  extraReadOnlyBins: Set<string>
  extraRiskRules: RiskRule[]
  extraPolicyNotes?: string
  rawUserConfig?: SafetyJudgeUserConfig
}

export interface ApprovalGrant {
  key: string
  workspace: string
  tool: string
  scopeId: string
  label: string
  duration: GrantDuration
  createdAt: number
  expiresAt?: number
  policyGeneration?: string
}

export interface GrantCandidate {
  workspace: string
  tool: string
  scopeId: string
  label: string
}

export interface PendingArtifactBatch {
  paths: string[]
}

export function addBounded(set: Set<string>, value: string): void {
  if (!value) return
  if (set.has(value)) {
    set.delete(value)
    set.add(value)
    return
  }
  set.add(value)
  if (set.size > MAX_TRACKED_ARTIFACTS) {
    const first = set.values().next().value
    if (first !== undefined) set.delete(first)
  }
}

export interface RiskRule {
  id: string
  label: string
  pattern: RegExp
  forceAsk?: boolean
  protected?: boolean
  /** If true, headless subagents cannot auto-allow via judge alone (explicit user grant can still permit non-protected scopes) */
  blockHeadless?: boolean
  /** Minimum profile required for this rule to apply (defaults to "relaxed", i.e. active in all profiles) */
  minProfile?: ProfileName
  /** When set, only match parsed shell segments whose unquoted command binary (or prefix for `mkfs*`) matches one of these names */
  cmdBins?: string[]
  /** When set alongside `cmdBins: ["git"]`, require the parsed git subcommand (outside `-m`/`--message`) to match one of these verbs */
  gitSubcommands?: string[]
  /** When set, match only across a multi-segment pipeline where an upstream binary feeds a downstream shell sink */
  pipeUpstreamBins?: string[]
  pipeDownstreamBins?: string[]
}

export interface JudgeResult {
  decision: "allow" | "ask"
  pAllow: number
  latencyMs: number
  reasonTag?: string
  error?: string
  backend?: "native" | "chat" | "direct-loopback"
  judgeModel?: string
  stage?: 1 | 2
  stage2Veto?: boolean
}

export interface ShellWord {
  raw: string
  unquoted: string
}

export interface ParsedCommand {
  words: ShellWord[]
  redirectTargets: string[]
}

export interface ParsedRemoteInvocation {
  bin: "ssh" | "scp" | "sftp"
  dest?: string
  port?: string
  remoteCmd?: string
  logFile?: string
  hasUnsafeOption?: boolean
}

export const SSH_UNSAFE_FLAGS = new Set(["E", "L", "R", "D", "W", "f", "N", "w", "S", "O", "M"])
export const SSH_UNSAFE_OPT_PAT = /^(?:localcommand|proxycommand|remotecommand|permitlocalcommand|controlpath|controlmaster)\b/i

export interface RiskAssessment {
  risky: boolean
  ruleId?: string
  label?: string
  forceAsk?: boolean
  /** True only for protected paths, self-extension, and catastrophic disk/shred tools (never grantable; enforced in shadow and off modes) */
  protected?: boolean
  blockHeadless?: boolean
  truncated?: boolean
  matchOffset?: number
  /** Explains why the prompt falls back to binary Yes/No instead of the 5-option scoped grant picker */
  binaryReason?: string
  /** Present ONLY when a single clean narrow scope can be safely granted (never set for protected, truncated, or multi-rule compound calls) */
  grantCandidate?: GrantCandidate
  /** Multiple concrete scopes that must ALL be granted for a single-rule multi-host command (e.g. two SSH hosts in one call) */
  requiredGrants?: GrantCandidate[]
}

export interface RuleMatch {
  rule: RiskRule
  offset: number
}

export interface UserJudgeContext {
  currentRequest: string
  priorMessages: string[]
  confirmedProposal?: string
  recentActions: string[]
  agentThinking?: string
  delegatedTask?: string
  agentContext?: { kind: string; name?: string }
}

export interface OmpModelLike {
  provider: string
  id: string
  api?: string
  baseUrl?: string
  requestModelId?: string
  headers?: Record<string, string>
}

export interface OmpModelRegistryLike {
  find?: (provider: string, id: string) => OmpModelLike | undefined
  getAvailable?: (capability?: string) => OmpModelLike[]
  getProviderBaseUrl?: (provider: string) => string | undefined
  getApiKey?: (model: OmpModelLike) => Promise<string | undefined>
  getApiKeyForProvider?: (provider: string) => Promise<string | undefined>
  getApiKeyAndHeaders?: (model: OmpModelLike) => Promise<{ ok: boolean; apiKey?: string; headers?: Record<string, string>; error?: string }>
}

export interface PiAiJudgmentModule {
  isJudgmentApi?: (api: string) => boolean
  createNativeJudge?: (
    model: OmpModelLike,
    opts: { apiKey?: string; headers?: Record<string, string>; fetch?: typeof fetch; timeoutMs?: number },
  ) => {
    judge: (
      req: { state: Record<string, unknown>; questions: Record<string, unknown> },
      opts?: { signal?: AbortSignal },
    ) => Promise<{ answers?: Record<string, { choice?: string; confidence?: number; probabilities?: Record<string, number> }> }>
  }
  TextJudge?: new (backend: unknown) => {
    judge: (
      req: { state: Record<string, unknown>; questions: Record<string, unknown> },
      opts?: { signal?: AbortSignal },
    ) => Promise<{ answers?: Record<string, { choice?: string; confidence?: number; probabilities?: Record<string, number> }> }>
  }
  chatTextBackend?: (model: OmpModelLike, opts: { apiKey?: string; sessionId?: string }) => unknown
}

export type InteractiveDecision =
  | { approved: false }
  | { approved: true; grantDuration?: GrantDuration }
