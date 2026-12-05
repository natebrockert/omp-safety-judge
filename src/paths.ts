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

export function isImmutableProtectedPath(targetPath: string, cwd: string): boolean {
  const lex = resolveLexical(targetPath, cwd)
  const real = resolveRealTarget(targetPath, cwd)
  if (matchesSelfExt(targetPath, cwd)) return true

  // Derive the full advertised agent-dir immutable floor from resolved AGENT_DIR (supports PI_CODING_AGENT_DIR / PI_CONFIG_DIR / OMP_PROFILE)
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

export function extractTargetPaths(input: Record<string, unknown>): string[] {
  const out: string[] = []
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
  // OMP 19.4.3 patch-mode edit nests `rename` / `path` / `op: "delete"` inside `edits: [{ op, rename, path, diff }]`
  if (Array.isArray(input.edits)) {
    for (const item of input.edits) {
      if (typeof item === "object" && item !== null) {
        scanObjectKeys(item as Record<string, unknown>)
      }
    }
  }
  const patchText = typeof input.input === "string" ? input.input : typeof input._input === "string" ? input._input : ""
  if (patchText) {
    // Legacy & OMP patch headers (`*** Update/Add/Delete File: <path>` and `*** Move to: <path>` / `*** Move to File: <path>`)
    for (const m of patchText.matchAll(/^\*{3}\s+(?:(?:Update|Add|Delete)\s+File|Move to(?:\s+File)?):\s*(.+)$/gm)) {
      const p = m[1]?.trim()
      if (p) pushPath(p)
    }
    // OMP 19.4.3 hashline file headers (`¶ <path>#hash`, `[<path>#hash]`) and move directives (`MV <dest>`)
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
  return [...new Set(out)]
}
