// Path normalization, symlink resolution, git worktree discovery, immutable floor checks, and edit target extraction.
import { execFileSync } from "node:child_process"
import { existsSync, realpathSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, isAbsolute, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import { PROTECTED_PATH_PATS, SELF_EXT_PAT } from "./profiles.ts"
import {
  AGENT_DIR,
  AUDIT_LOG_PATH,
  CONFIG_PATH,
  GRANTS_PATH,
  OMP_CONFIG_PATH,
  SELF_EXT_ROOTS,
  WORKTREE_CACHE_TTL_MS,
  getOmpConfigOverlayPaths,
} from "./types.ts"

const worktreeCache = new Map<string, { paths: string[]; fetchedAt: number; expiresAt: number }>()

export function expandHome(p: string): string {
  if (p === "~") return homedir()
  if (p.startsWith("~/")) return join(homedir(), p.slice(2))
  return p
}

export function resolveLexical(targetPath: string, cwd: string): string {
  const expanded = expandHome(targetPath.trim())
  return isAbsolute(expanded) ? resolve(expanded) : resolve(cwd, expanded)
}

export function resolveRealTarget(targetPath: string, cwd: string): string {
  const lex = resolveLexical(targetPath, cwd)
  const trailing: string[] = []
  let cur = lex
  for (let i = 0; i < 64; i++) {
    if (existsSync(cur)) {
      try {
        const real = realpathSync(cur)
        return trailing.length ? join(real, ...trailing.reverse()) : real
      } catch {
        return lex
      }
    }
    const parent = dirname(cur)
    if (parent === cur) break
    trailing.push(cur.slice(parent.length).replace(/^\/+/, ""))
    cur = parent
  }
  return lex
}

export function getLinkedWorktreeRoots(cwd: string, forceRefresh = false): string[] {
  const key = resolve(cwd)
  const now = Date.now()
  const cached = worktreeCache.get(key)
  if (!forceRefresh && cached && cached.expiresAt > now) return cached.paths
  if (forceRefresh && cached && now - cached.fetchedAt < 1_000) return cached.paths

  const roots: string[] = [key]
  const realKey = resolveRealTarget(key, key)
  const realHome = resolveRealTarget(homedir(), key)
  try {
    const toplevel = execFileSync("git", ["-C", key, "rev-parse", "--show-toplevel"], {
      encoding: "utf8",
      timeout: 1_000,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim()
    const realTop = toplevel ? resolveRealTarget(toplevel, key) : ""
    // Only expand to linked worktrees when cwd IS a worktree/repo root (never widen above a subdir or $HOME)
    if (realTop && realTop === realKey && realTop !== realHome && realTop !== "/") {
      const out = execFileSync("git", ["-C", key, "worktree", "list", "--porcelain"], {
        encoding: "utf8",
        timeout: 1_500,
        stdio: ["ignore", "pipe", "ignore"],
      })
      for (const stanza of out.split(/\r?\n\r?\n/)) {
        const lines = stanza.split(/\r?\n/).map((l) => l.trim())
        if (lines.includes("bare")) continue
        for (const line of lines) {
          if (line.startsWith("worktree ")) {
            const wt = line.slice("worktree ".length).trim()
            if (wt) {
              const resolvedWt = resolve(wt)
              const realWt = resolveRealTarget(resolvedWt, key)
              if (realWt !== realHome && realWt !== "/") roots.push(resolvedWt)
            }
          }
        }
      }
    }
  } catch {
    // Not a git repo or git unavailable; fall back to cwd only
  }
  const unique = [...new Set(roots)]
  worktreeCache.set(key, { paths: unique, fetchedAt: now, expiresAt: now + WORKTREE_CACHE_TTL_MS })
  return unique
}

export function isWithinRoot(targetPath: string, cwd: string, root: string): boolean {
  const realRoot = resolveRealTarget(root, cwd)
  const realTarget = resolveRealTarget(targetPath, cwd)
  return realTarget === realRoot || realTarget.startsWith(`${realRoot}/`)
}

export function matchesSelfExt(targetPath: string, cwd: string): boolean {
  const lex = resolveLexical(targetPath, cwd)
  const real = resolveRealTarget(targetPath, cwd)
  if (SELF_EXT_PAT.test(lex) || SELF_EXT_PAT.test(real)) return true
  for (const root of SELF_EXT_ROOTS) {
    if (lex === root || lex.startsWith(`${root}/`) || real === root || real.startsWith(`${root}/`)) return true
  }
  return false
}

export function isBroadSystemRoot(targetPath: string, cwd: string): boolean {
  const real = resolveRealTarget(targetPath, cwd)
  const rawBroad = ["/", "/Users", "/home", "/var", "/private", "/private/var", "/etc", "/private/etc", "/System", homedir()]
  for (const root of rawBroad) {
    if (real === root || real === resolveRealTarget(root, cwd)) return true
  }
  return false
}

export function isImmutableProtectedPath(targetPath: string, cwd: string): boolean {
  const lex = resolveLexical(targetPath, cwd)
  const real = resolveRealTarget(targetPath, cwd)
  if (matchesSelfExt(targetPath, cwd)) return true

  // Derive the full advertised agent-dir immutable floor from resolved AGENT_DIR (supports PI_CODING_AGENT_DIR / PI_CONFIG_DIR / OMP_PROFILE)
  // plus any active `--config` / `PI_CONFIG_FILES` overlays so a workspace-resident overlay cannot be silently edited to hijack judge/workspace policy.
  const agentFiles = [
    CONFIG_PATH,
    GRANTS_PATH,
    AUDIT_LOG_PATH,
    OMP_CONFIG_PATH,
    join(AGENT_DIR, "config.yaml"),
    join(AGENT_DIR, "models.yml"),
    join(AGENT_DIR, "models.yaml"),
    join(AGENT_DIR, "auth.json"),
    join(AGENT_DIR, ".env"),
    ...getOmpConfigOverlayPaths(),
  ]
  for (const p of agentFiles) {
    const r = resolveRealTarget(p, cwd)
    if (lex === p || real === r || lex.startsWith(`${p}.`) || real.startsWith(`${r}.`)) return true
  }
  const agentDirs = [join(AGENT_DIR, "extensions"), join(AGENT_DIR, "rules")]
  for (const dir of agentDirs) {
    const r = resolveRealTarget(dir, cwd)
    if (lex === dir || lex.startsWith(`${dir}/`) || real === r || real.startsWith(`${r}/`)) return true
  }
  return PROTECTED_PATH_PATS.some((re) => re.test(lex) || re.test(real))
}

export function hasNonFileUriScheme(rawPath: string): boolean {
  const cleaned = rawPath.trim()
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(cleaned) && !/^file:\/\//i.test(cleaned)
}

export type InternalWriteUri =
  | { kind: "agent-message"; target: string }
  | { kind: "agent-peer-message"; target: string }
  | { kind: "agent-control"; target: string; action: "model" | "effort" }
  | { kind: "proc-kill"; target: string }
  | { kind: "proc-mode"; target: string }
  | { kind: "proc-stdin"; target: string }
  | { kind: "unresolved"; uri: string }

const SAFE_URI_ID_PAT = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

export function classifyInternalWriteUri(rawPath: string): InternalWriteUri {
  const cleaned = rawPath.trim()

  const agentMatch = cleaned.match(/^agent:\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?$/i)
  if (agentMatch) {
    const target = agentMatch[1] ?? ""
    const pathname = agentMatch[2] ?? ""
    const query = agentMatch[3] ?? ""
    if (!SAFE_URI_ID_PAT.test(target) || target.toLowerCase() === "peers") {
      return { kind: "unresolved", uri: cleaned }
    }
    const isPid = /^\d+$/.test(target)
    const lowerPath = pathname.toLowerCase()
    if (lowerPath === "" || lowerPath === "/") {
      if (query === "" || (query === "?progress" && target.toLowerCase() !== "all")) {
        return isPid
          ? { kind: "agent-peer-message", target }
          : { kind: "agent-message", target }
      }
      return { kind: "unresolved", uri: cleaned }
    }
    if (!isPid && target.toLowerCase() !== "all" && query === "" && (lowerPath === "/model" || lowerPath === "/effort")) {
      return { kind: "agent-control", target, action: lowerPath.slice(1) as "model" | "effort" }
    }
    return { kind: "unresolved", uri: cleaned }
  }

  const procMatch = cleaned.match(/^proc:\/\/([^/?#]+)(\/[^?#]*)?$/i)
  if (procMatch) {
    const target = procMatch[1] ?? ""
    const lowerPath = (procMatch[2] ?? "").toLowerCase()
    if (!SAFE_URI_ID_PAT.test(target)) {
      return { kind: "unresolved", uri: cleaned }
    }
    if (lowerPath === "/kill") return { kind: "proc-kill", target }
    if (lowerPath === "/mode") return { kind: "proc-mode", target }
    if (lowerPath === "" || lowerPath === "/") return { kind: "proc-stdin", target }
    return { kind: "unresolved", uri: cleaned }
  }

  return { kind: "unresolved", uri: cleaned }
}

export function cleanHashlinePathToken(raw: string): string {
  // Mirror OMP 19.4.3 path-utils.ts expandPath + hashline wrapper stripping so the judge classifies the same canonical target
  let trimmed = raw
    .trim()
    .replace(/[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g, " ")
    .replace(/^\u00B6+/, "")
    .trim()
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
      (trimmed.startsWith("<") && trimmed.endsWith(">")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]")))
  ) {
    trimmed = trimmed.slice(1, -1).trim()
  }
  trimmed = trimmed.replace(/#[0-9a-fA-F]{4}$/, "").trim()
  if (trimmed.length >= 2 && ((trimmed.startsWith('"') && trimmed.endsWith('"')) || (trimmed.startsWith("'") && trimmed.endsWith("'")))) {
    trimmed = trimmed.slice(1, -1).trim()
  }
  // Strip stray leading `:` (e.g. `:/etc/hosts`, `:~/.ssh/config`, `:../x`) and `@` prefix (e.g. `@~/.ssh/config`)
  if (/^:(?=[/\\~]|\.\.?[/\\]|[A-Za-z]:)/.test(trimmed)) {
    trimmed = trimmed.slice(1)
  }
  if (trimmed.startsWith("@") && trimmed.length > 1) {
    trimmed = trimmed.slice(1)
  }
  if (/^:(?=[/\\~]|\.\.?[/\\]|[A-Za-z]:)/.test(trimmed)) {
    trimmed = trimmed.slice(1)
  }
  if (/^file:\/\//i.test(trimmed)) {
    try {
      return fileURLToPath(trimmed)
    } catch {
      return trimmed
    }
  }
  return trimmed
}

const TARGET_PATH_KEYS = [
  "path",
  "file_path",
  "filePath",
  "target",
  "filename",
  "file",
  "destination",
  "new_path",
  "move",
  "rename",
  "dest",
  "to",
] as const

const SLOPPY_PATCH_START_PAT = /^(?:[ \t]*\r?\n)*@@:(?:begin(?=[ \t]*(?:\r?\n|$))|open(?=[ \t]|\r?\n|$))/

function parseSloppyPathToken(raw: string): string | undefined {
  const trimmed = raw.trim()
  if (!trimmed || /(?:^|\s)all$/i.test(trimmed)) return undefined
  if (trimmed.startsWith('"')) {
    try {
      const parsed = JSON.parse(trimmed)
      return typeof parsed === "string" && parsed.trim() ? parsed.trim() : undefined
    } catch {
      return undefined
    }
  }
  return trimmed
}

export function extractEditTargets(input: Record<string, unknown>): { paths: string[]; hasUnresolvedTarget: boolean } {
  const out: string[] = []
  let hasUnresolvedTarget = false
  const pushPath = (raw: string) => {
    const t = raw.trim()
    if (!t) return
    const cleaned = cleanHashlinePathToken(t)
    if (cleaned) out.push(cleaned)
    if (cleaned !== t) out.push(t)
  }
  const scanObjectKeys = (obj: Record<string, unknown>) => {
    for (const key of TARGET_PATH_KEYS) {
      const v = obj[key]
      if (typeof v === "string" && v.trim()) pushPath(v)
    }
  }
  scanObjectKeys(input)
  for (const arrKey of ["paths", "files"]) {
    const arr = input[arrKey]
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === "string" && item.trim()) pushPath(item)
      }
    }
  }
  // Patch-mode edit nests `rename` / `path` / `op: "delete"` inside `edits: [{ op, rename, path, diff }]`
  if (Array.isArray(input.edits)) {
    for (const item of input.edits) {
      if (typeof item === "object" && item !== null) {
        scanObjectKeys(item as Record<string, unknown>)
      }
    }
  }
  const patchText = typeof input.input === "string" ? input.input : typeof input._input === "string" ? input._input : ""
  if (patchText) {
    if (SLOPPY_PATCH_START_PAT.test(patchText)) {
      // Sloppy edit mode (`@@:open <path>` ... `@@:end`) — stop at `@@:end` and fail closed on bare/wildcard `@@:open`
      for (const line of patchText.split(/\r?\n/)) {
        if (/^@@:end[ \t]*$/.test(line)) break
        if (line === "@@:open" || /^@@:open[ \t]*$/.test(line)) {
          hasUnresolvedTarget = true
          continue
        }
        if (/^@@:open[ \t]+/.test(line)) {
          const parsed = parseSloppyPathToken(line.replace(/^@@:open[ \t]+/, ""))
          if (parsed) pushPath(parsed)
          else hasUnresolvedTarget = true
        }
      }
    } else {
      // Legacy & OMP patch headers (`*** Update/Add/Delete/Edit File: <path>` and `*** Move to: <path>` / `*** Move to File: <path>`)
      // Match horizontal whitespace only after `:` so empty headers cannot capture the following line.
      for (const m of patchText.matchAll(
        /^\*{3}[ \t]+(?:(?:Update|Add|Delete|Edit)[ \t]+File|Move[ \t]+to(?:[ \t]+File)?):[ \t]*([^\r\n]*)$/gim,
      )) {
        const rawTarget = m[1]?.trim() ?? ""
        if (!rawTarget) {
          hasUnresolvedTarget = true
          continue
        }
        if (/^\*{3}[ \t]+Edit[ \t]+File:/i.test(m[0])) {
          const parsed = parseSloppyPathToken(rawTarget)
          if (parsed) pushPath(parsed)
          else hasUnresolvedTarget = true
        } else {
          pushPath(rawTarget)
        }
      }
      // Hashline file headers (`¶ <path>#hash`, `[<path>#hash]`) and move directives (`MV <dest>`)
      for (const line of patchText.split(/\r?\n/)) {
        const t = line.trim()
        if (t.startsWith("\u00B6")) {
          const p = cleanHashlinePathToken(t)
          if (p) out.push(p)
        } else if (t.startsWith("[") && t.endsWith("]") && t.length > 2 && !t.includes(" ")) {
          const inner = cleanHashlinePathToken(t)
          if (inner && (inner.includes("/") || inner.includes("."))) out.push(inner)
        } else {
          const mv = t.match(/^MV\s+(.+)$/)
          if (mv) {
            const p = cleanHashlinePathToken(mv[1])
            if (p) out.push(p)
          }
        }
      }
    }
  }
  return { paths: [...new Set(out)], hasUnresolvedTarget }
}

export function extractTargetPaths(input: Record<string, unknown>): string[] {
  return extractEditTargets(input).paths
}
