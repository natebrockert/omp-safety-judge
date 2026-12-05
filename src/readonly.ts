// Verified read-only command & pipeline classifier and SSH/SCP/SFTP transfer parser.
import { basename } from "node:path"
import { getActivePolicy } from "./config.ts"
import {
  extractCommandSubstitutions,
  parseCommandTokens,
  parseSshCommandWords,
  skipLeadingWrappers,
  splitShellStatements,
  stripHeredocBodies,
  stripSingleQuotedRegions,
} from "./shell.ts"
import type { ParsedRemoteInvocation, ShellWord } from "./types.ts"


// `uniq [opts] [input [output]]` writes to its 2nd positional operand on macOS & Linux — only allow <= 1 positional operand!
export function isReadOnlyUniq(rest: string[]): boolean {
  let positionals = 0
  let pastDD = false
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]
    if (!pastDD && w === "--") {
      pastDD = true
      continue
    }
    if (!pastDD && w.startsWith("-") && w !== "-") {
      if (["-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"].includes(w) && i + 1 < rest.length) {
        i++
      }
      continue
    }
    positionals++
    if (positionals > 1) return false
  }
  return true
}

const READONLY_HOSTNAME_FLAGS = new Set([
  "-f",
  "-s",
  "-d",
  "-i",
  "-I",
  "-a",
  "-A",
  "--fqdn",
  "--long",
  "--short",
  "--domain",
  "--ip-address",
  "--all-ip-addresses",
  "--alias",
  "--all-fqdns",
])

export function isReadOnlyHostname(rest: string[]): boolean {
  // `hostname newname` sets the system hostname; allow ONLY inspection flags with zero positional args
  return rest.every((w) => READONLY_HOSTNAME_FLAGS.has(w))
}

const READONLY_DATE_BOOL_FLAGS = new Set(["-u", "--utc", "--universal", "-R", "--rfc-email", "--rfc-2822", "-I", "--iso-8601"])
const READONLY_DATE_VAL_FLAGS = new Set(["-d", "--date", "-r", "--reference", "--rfc-3339"])

export function isReadOnlyDate(rest: string[]): boolean {
  // Strict allowlist of read-only inspection flags & `+FORMAT` positionals (rejects GNU `--se`/`--set`, `-s`, BSD numeric set, and unknown flags)
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]
    if (READONLY_DATE_BOOL_FLAGS.has(w)) continue
    if (READONLY_DATE_VAL_FLAGS.has(w)) {
      if (i + 1 >= rest.length) return false
      i++
      continue
    }
    if (/^--(?:date|reference|iso-8601|rfc-3339)=/.test(w)) continue
    if (w.startsWith("+")) continue
    return false
  }
  return true
}

export const PURE_READONLY_BINS = new Set([
  "cd",
  "pwd",
  "ls",
  "ll",
  "la",
  "cat",
  "head",
  "tail",
  "wc",
  "cut",
  "tr",
  "stat",
  "file",
  "which",
  "uname",
  "whoami",
  "id",
  "df",
  "du",
  "ps",
  "lsof",
  "uptime",
  "free",
  "echo",
  "printf",
  "true",
  "false",
  "nl",
  "column",
  "fold",
  "basename",
  "dirname",
  "realpath",
  "readlink",
  "shasum",
  "sha1sum",
  "sha256sum",
  "sha512sum",
  "b2sum",
  "cksum",
  "md5",
  "md5sum",
  "grep",
  "egrep",
  "fgrep",
  "ag",
  "cmp",
  "comm",
  "jq",
  "strings",
  "lsblk",
  "printenv",
  "test",
  "[",
  "exit",
  "pidof",
  "pgrep",
  "ss",
  "findmnt",
  "sensors",
])

export function isSafeSedScript(expr: string): boolean {
  // Split on `;` outside simple regexes and allow ONLY address+p/d/q or pure s<delim>...<delim>...<delim>[gGiIp0-9]* (NO e/w!)
  const parts = expr.split(";").map((s) => s.trim()).filter(Boolean)
  if (parts.length === 0) return false
  for (const part of parts) {
    // Line range/address print/delete/quit (e.g. `1,45p`, `12p`, `$p`, `/pat/p`, `1,20!d`)
    if (/^(?:[0-9$]+(?:,[0-9$]+)?|\/[^/]*\/)!?[pdq]$/.test(part)) continue
    // Pure substitution `s<delim>pat<delim>rep<delim>flags` (optionally with line address prefix)
    const stripped = part.replace(/^(?:[0-9$]+(?:,[0-9$]+)?)\s*/, "")
    if (stripped.startsWith("s") && stripped.length >= 4) {
      const delim = stripped[1]
      if (!delim || /\s/.test(delim)) return false
      let segCount = 0
      let endIdx = -1
      for (let i = 2; i < stripped.length; i++) {
        if (stripped[i] === "\\" && i + 1 < stripped.length) {
          i++
          continue
        }
        if (stripped[i] === delim) {
          segCount++
          if (segCount === 2) {
            endIdx = i
            break
          }
        }
      }
      if (endIdx < 0) return false
      const flags = stripped.slice(endIdx + 1)
      // Strictly forbid `e` (execute!) and `w` (write file!) flags
      if (/^[gGiIp0-9]*$/.test(flags)) continue
    }
    return false
  }
  return true
}

export function isSafeReadOnlySed(rest: string[]): boolean {
  const scripts: string[] = []
  let expectExpr = false
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]
    if (expectExpr) {
      scripts.push(w)
      expectExpr = false
      continue
    }
    if (w === "--") {
      if (scripts.length === 0 && rest[i + 1]) scripts.push(rest[i + 1])
      break
    }
    if (w.startsWith("-")) {
      if (
        w === "--in-place" ||
        w.startsWith("--in-place=") ||
        w === "--file" ||
        w.startsWith("--file=") ||
        (/^-[a-zA-Z]+$/.test(w) && (w.includes("i") || w.includes("f")))
      ) {
        return false
      }
      if (w === "-e" || w === "--expression") {
        expectExpr = true
        continue
      }
      if (w.startsWith("--expression=")) {
        scripts.push(w.slice("--expression=".length))
        continue
      }
      if (/^-[a-zA-Z]*e$/.test(w)) {
        expectExpr = true
        continue
      }
      continue
    }
    if (scripts.length === 0) {
      scripts.push(w)
    }
  }
  if (expectExpr || scripts.length === 0) return false
  return scripts.every(isSafeSedScript)
}

export function isReadOnlyCurl(rest: string[]): boolean {
  if (rest.length === 0) return false
  if (rest.length === 1 && (rest[0] === "--version" || rest[0] === "-V")) return true
  for (let i = 0; i < rest.length; i++) {
    const w = rest[i]
    if (w === "-X" || w === "--request") {
      const method = (rest[++i] ?? "").toUpperCase()
      if (method !== "GET" && method !== "HEAD") return false
      continue
    }
    if (w.startsWith("--request=")) {
      const method = w.slice("--request=".length).toUpperCase()
      if (method !== "GET" && method !== "HEAD") return false
      continue
    }
    if (/^-X.+$/.test(w)) {
      const method = w.slice(2).toUpperCase()
      if (method !== "GET" && method !== "HEAD") return false
      continue
    }
    // Block any output-file, upload, form, body-data, cookie-jar, header-dump, or config-file options
    if (
      [
        "-o",
        "--output",
        "-O",
        "--remote-name",
        "--remote-name-all",
        "-J",
        "--remote-header-name",
        "-D",
        "--dump-header",
        "-c",
        "--cookie-jar",
        "-K",
        "--config",
        "-d",
        "--data",
        "--data-ascii",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "--json",
        "-F",
        "--form",
        "--form-string",
        "-T",
        "--upload-file",
        "--trace",
        "--trace-ascii",
      ].includes(w) ||
      /^--(?:output|dump-header|cookie-jar|config|data(?:-[a-z]+)?|json|form(?:-[a-z]+)?|upload-file|trace(?:-ascii)?)=/.test(w) ||
      /^-[a-zA-Z]*[oOJDcKdFT]/.test(w)
    ) {
      return false
    }
  }
  return true
}

export function isVerifiedReadOnlySegment(seg: string, depth = 0): boolean {
  if (depth > 2) return false
  const strippedSingle = stripSingleQuotedRegions(seg)
  // Reject process substitutions and backticks; allow $(...) ONLY when every inner substitution is also verified read-only
  if (/(?:`|<[(]|>[(])/.test(strippedSingle)) return false
  if (/\$\(/.test(strippedSingle)) {
    const subs = extractCommandSubstitutions(seg)
    if (subs.length === 0) return false
    for (const sub of subs) {
      if (!isVerifiedReadOnlyScript(sub, depth + 1)) return false
    }
  }

  // Handle simple control-flow framing (`done`, `fi`, `{ ... }`, `do <cmd>`, `then <cmd>`, `else <cmd>`, `for x in ...`)
  const trimmed = seg.trim()
  if (trimmed === "done" || trimmed === "fi" || trimmed === "}" || trimmed === "{") return true
  if (/^for\s+[A-Za-z_][A-Za-z0-9_]*\s+in\b/.test(trimmed)) {
    return parseCommandTokens(trimmed).redirectTargets.length === 0
  }
  const bodySeg = trimmed.replace(/^(?:do|then|else|elif|if|\{)\s+/, "").replace(/\s+\}$/, "").trim()
  if (bodySeg !== trimmed) {
    return isVerifiedReadOnlySegment(bodySeg, depth)
  }

  const { words, redirectTargets } = parseCommandTokens(trimmed)
  if (redirectTargets.length > 0 || words.length === 0) return false

  // Allow pure variable assignment segments like `S=.var` (substitutions already verified above)
  let idx = 0
  while (idx < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[idx].unquoted)) idx++
  if (idx >= words.length) return true

  const bin = basename(words[idx].unquoted).toLowerCase()
  const rest = words.slice(idx + 1).map((w) => w.unquoted)

  if (PURE_READONLY_BINS.has(bin)) return true

  if (bin === "uniq") {
    return isReadOnlyUniq(rest)
  }
  if (bin === "date") {
    return isReadOnlyDate(rest)
  }
  if (bin === "hostname") {
    return isReadOnlyHostname(rest)
  }
  if (bin === "env" || bin === "mount") {
    return rest.length === 0
  }
  if (bin === "apcaccess") {
    return rest.length === 0 || rest[0] === "status"
  }
  if (bin === "crontab") {
    return rest.includes("-l") && !rest.some((w) => ["-e", "-r", "-i"].includes(w))
  }
  if (bin === "ip") {
    const nonFlags = rest.filter((w) => !w.startsWith("-"))
    const obj = nonFlags[0] ?? ""
    const action = nonFlags[1] ?? "show"
    return (
      ["addr", "address", "a", "route", "r", "link", "l", "neigh", "neighbor", "n"].includes(obj) &&
      ["show", "list", "ls", "get"].includes(action)
    )
  }
  if (bin === "openssl") {
    return rest[0] === "x509" && rest.includes("-noout") && !rest.some((w) => w === "-out" || w.startsWith("-out="))
  }
  if (bin === "diff") {
    return !rest.some((w) => w === "--output" || w.startsWith("--output="))
  }
  if (bin === "command") {
    return rest.length >= 2 && (rest[0] === "-v" || rest[0] === "-V")
  }
  if (bin === "rg") {
    return !rest.some((w) => w === "--pre" || w.startsWith("--pre="))
  }
  if (bin === "sort") {
    return !rest.some((w) => w === "-o" || w.startsWith("-o") || w === "--output" || w.startsWith("--output="))
  }
  if (bin === "find") {
    return !rest.some((w) => /^-(?:delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)$/.test(w))
  }
  if (bin === "awk" || bin === "gawk" || bin === "mawk" || bin === "nawk") {
    if (
      rest.some(
        (w) =>
          w === "-i" ||
          w === "--include" ||
          w.startsWith("--include=") ||
          w === "-f" ||
          w.startsWith("-f") ||
          w === "--file" ||
          w.startsWith("--file="),
      )
    ) {
      return false
    }
    const joinedRest = rest.join(" ")
    const noRegex = joinedRest.replace(/\/(?:\\.|[^/\\])*\//g, " ")
    if (/\b(?:system|getline|close)\b/.test(joinedRest) || />>?|\|/.test(noRegex)) return false
    return true
  }
  if (bin === "sed") {
    return isSafeReadOnlySed(rest)
  }
  if (bin === "docker") {
    return rest.length >= 1 && ["ps", "logs", "inspect", "stats", "images", "version", "info"].includes(rest[0])
  }
  const extraRO = getActivePolicy().extraReadOnlyBins
  if (extraRO.size > 0) {
    if (extraRO.has(bin)) return true
    const nonFlags = rest.filter((w) => !w.startsWith("-"))
    // 1-token subcommand entry (e.g. `ha:info`) requires NO second positional subcommand verb (prevents `ha:addons` allowing `ha addons restart`)
    if (nonFlags.length === 1 && extraRO.has(`${bin}:${nonFlags[0].toLowerCase()}`)) {
      return true
    }
    // 2-token subcommand entry (e.g. `ha:core logs`, `ha:addons info`) matches exact leading 2-token subcommand leaf
    if (nonFlags.length >= 2 && extraRO.has(`${bin}:${nonFlags[0].toLowerCase()} ${nonFlags[1].toLowerCase()}`)) {
      return true
    }
  }
  if (bin === "systemctl") {
    return rest.length >= 1 && ["status", "is-active", "is-enabled", "list-units", "list-timers", "cat"].includes(rest[0])
  }
  if (bin === "journalctl") {
    return !rest.some((w) => w.startsWith("--vacuum") || ["--rotate", "--flush", "--relinquish-var"].includes(w))
  }
  if (bin === "zpool") {
    return rest.length >= 1 && ["status", "list", "iostat"].includes(rest[0])
  }
  if (bin === "zfs") {
    return rest.length >= 1 && ["list", "get"].includes(rest[0])
  }
  if (bin === "curl") {
    return isReadOnlyCurl(rest)
  }
  if (bin === "git") {
    if (rest.some((w) => w === "-c" || w === "--output" || w.startsWith("--output=") || w === "--ext-diff")) return false
    let j = 0
    while (j < rest.length && rest[j] === "-C") j += 2
    const sub = rest[j]
    if (!sub) return false
    if (
      [
        "status",
        "log",
        "show",
        "diff",
        "grep",
        "rev-parse",
        "describe",
        "shortlog",
        "blame",
        "ls-files",
        "ls-tree",
        "cat-file",
        "merge-base",
        "rev-list",
      ].includes(sub)
    ) {
      return true
    }
    if (sub === "branch") {
      const bFlags = new Set(["-a", "--all", "-l", "--list", "-r", "--remotes", "-v", "-vv", "--show-current"])
      return rest.slice(j + 1).every((w) => bFlags.has(w))
    }
    if (sub === "remote" && rest[j + 1] === "-v" && rest.length === j + 2) return true
    if (sub === "worktree" && rest[j + 1] === "list") return true
    return false
  }
  return false
}

export function isVerifiedReadOnlyScript(script: string, depth = 0): boolean {
  if (depth > 2) return false
  if (/(?:<<|`|<[(]|>[(])/.test(stripSingleQuotedRegions(script))) return false
  const pipes = splitShellStatements(script)
  if (pipes.length === 0) return false
  for (const pipe of pipes) {
    for (const seg of pipe) {
      if (!isVerifiedReadOnlySegment(seg, depth)) return false
    }
  }
  return true
}

export function isVerifiedReadOnlySshCommand(cmd: string): boolean {
  // Never fast-allow heredocs, backticks, or process substitutions
  const { outer, execBodies, expandingBodies } = stripHeredocBodies(cmd)
  if (execBodies.length > 0 || expandingBodies.length > 0) return false
  if (/(?:<<|`|<[(]|>[(])/.test(stripSingleQuotedRegions(outer))) return false

  const pipes = splitShellStatements(outer)
  if (pipes.length === 0) return false
  let sawSsh = false

  for (const pipe of pipes) {
    for (const seg of pipe) {
      const { words, redirectTargets } = parseCommandTokens(seg)
      if (redirectTargets.length > 0 || words.length === 0) return false
      let idx = 0
      while (idx < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[idx].unquoted)) idx++
      if (idx >= words.length) {
        // Pure variable assignment segment in outer script
        if (!isVerifiedReadOnlySegment(seg, 0)) return false
        continue
      }
      const bin = basename(words[idx].unquoted).toLowerCase()

      if (bin === "ssh") {
        sawSsh = true
        const parsed = parseSshCommandWords(words, idx)
        if (!parsed.dest || /[\s$`]/.test(parsed.dest) || !parsed.remoteCmd || parsed.hasUnsafeOption) return false
        if (!isVerifiedReadOnlyScript(parsed.remoteCmd, 0)) return false
      } else {
        if (!isVerifiedReadOnlySegment(seg, 0)) return false
      }
    }
  }
  return sawSsh
}

function parseRemoteEndpointArg(arg: string, fallbackPort?: string): { dest?: string; port?: string } | null {
  // Handle explicit `scp://[user@]host[:port]/path` or `sftp://[user@]host[:port]/path` URIs
  if (/^(?:scp|sftp):\/\//i.test(arg)) {
    try {
      const u = new URL(arg)
      if (!u.hostname || /[\s$`]/.test(u.hostname)) return { dest: undefined }
      const userPrefix = u.username ? `${u.username}@` : ""
      return {
        dest: `${userPrefix}${u.hostname}`,
        port: u.port || fallbackPort,
      }
    } catch {
      return { dest: undefined }
    }
  }
  // Handle bracketed IPv6 `[user@][2001:db8::1]:path` (or bare `[2001:db8::1]` for sftp)
  const ipv6Match = arg.match(/^((?:[^/@\s]+@)?\[[0-9a-fA-F:]+\])(?::.*)?$/)
  if (ipv6Match) {
    return { dest: ipv6Match[1], port: fallbackPort }
  }
  // Standard `[user@]host:path` (reject local absolute/relative paths like `./a:b` or `/a:b`)
  if (!arg.startsWith("/") && !arg.startsWith("./") && !arg.startsWith("../")) {
    const colonIdx = arg.indexOf(":")
    if (colonIdx > 0 && !arg.slice(0, colonIdx).includes("/")) {
      const host = arg.slice(0, colonIdx)
      // Reject unbracketed multi-colon tokens (ambiguous IPv6 or malformed URI)
      if (!host || /[\s$`]/.test(host)) return { dest: undefined }
      return { dest: host, port: fallbackPort }
    }
  }
  return null
}

export function parseRemoteTransferWords(words: ShellWord[], cmdIdx: number, bin: "scp" | "sftp"): ParsedRemoteInvocation[] {
  // Walk each character in bundled short options (e.g. `-rP 2222`, `-rP2222`, `-Bo ...`) just like OpenSSH getopt!
  const valFlagChars =
    bin === "scp"
      ? new Set(["c", "D", "F", "i", "J", "l", "o", "P", "S", "X"])
      : new Set(["b", "B", "c", "D", "F", "i", "J", "l", "o", "P", "R", "S", "s", "X"])
  const boolFlagChars =
    bin === "scp"
      ? new Set(["3", "4", "6", "A", "B", "C", "O", "p", "q", "r", "R", "T", "v"])
      : new Set(["4", "6", "a", "C", "f", "N", "p", "q", "r", "v"])
  // Options that can override HostName / ProxyCommand / ssh_config / subsystem or execute batch files make endpoint grants unreliable
  const routingFlagChars = new Set(["o", "F", "J", "S", "D", "s", "b"])
  let port: string | undefined
  let hasUncertainRouting = false
  const positionals: string[] = []
  let pastDD = false
  for (let i = cmdIdx + 1; i < words.length; i++) {
    const w = words[i].unquoted
    if (!pastDD && w === "--") {
      pastDD = true
      continue
    }
    if (!pastDD && w.startsWith("-") && w !== "-") {
      if (w.startsWith("--")) {
        hasUncertainRouting = true
        continue
      }
      const body = w.slice(1)
      let consumesNext = false
      for (let k = 0; k < body.length; k++) {
        const ch = body[k]
        if (routingFlagChars.has(ch)) hasUncertainRouting = true
        if (valFlagChars.has(ch)) {
          const attached = body.slice(k + 1)
          if (ch === "P") {
            port = attached || words[i + 1]?.unquoted
          }
          if (!attached) consumesNext = true
          break
        }
        if (!boolFlagChars.has(ch)) {
          hasUncertainRouting = true
          break
        }
      }
      if (consumesNext && i + 1 < words.length) i++
      continue
    }
    positionals.push(w)
  }

  if (hasUncertainRouting) {
    return [{ bin, dest: undefined, port, hasUnsafeOption: true }]
  }

  const parsedEndpoints: ParsedRemoteInvocation[] = []
  for (const p of positionals) {
    const ep = parseRemoteEndpointArg(p, port)
    if (ep !== null) {
      parsedEndpoints.push({ bin, dest: ep.dest, port: ep.port })
    }
  }
  if (parsedEndpoints.length > 0) return parsedEndpoints

  if (bin === "sftp" && positionals.length === 1) {
    const p = positionals[0]
    if (p && !p.startsWith("/") && !/[\s$`]/.test(p) && !p.includes(":")) {
      return [{ bin, dest: p, port }]
    }
  }
  // Unresolved endpoint -> return dest: undefined so deriveBashGrantScopes forces one-time binary confirm
  return [{ bin, dest: undefined, port }]
}

export function listRemoteInvocations(script: string): ParsedRemoteInvocation[] {
  const out: ParsedRemoteInvocation[] = []
  const { outer } = stripHeredocBodies(script)
  for (const pipe of splitShellStatements(outer)) {
    for (const seg of pipe) {
      const { words } = parseCommandTokens(seg)
      const cmdIdx = skipLeadingWrappers(words)
      if (cmdIdx >= words.length) continue
      const bin = basename(words[cmdIdx].unquoted).toLowerCase()
      if (bin === "ssh") {
        out.push(parseSshCommandWords(words, cmdIdx))
      } else if (bin === "scp" || bin === "sftp") {
        out.push(...parseRemoteTransferWords(words, cmdIdx, bin))
      }
    }
  }
  return out
}
