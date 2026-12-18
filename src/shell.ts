// Quote-, heredoc-, and substitution-aware shell tokenizer, statement splitter, nested-script extractor, and redacted edit summarizer.
import { basename } from "node:path"
import { extractTargetPaths, hasNonFileUriScheme } from "./paths.ts"
import { HEREDOC_EXEC_BINS, SSH_BOOL_FLAGS, SSH_VALUE_FLAGS } from "./profiles.ts"
import { clipHeadTail, redactSecrets } from "./redact.ts"
import {
  MAX_EDIT_PREVIEW_CHARS,
  SSH_UNSAFE_FLAGS,
  SSH_UNSAFE_OPT_PAT,
  type ParsedCommand,
  type ParsedRemoteInvocation,
  type ShellWord,
} from "./types.ts"


export function normalizeBashForScan(cmd: string): string {
  // POSIX shells delete \<newline> with zero whitespace
  const joined = cmd.replace(/\\\r?\n/g, "")
  return joined.replace(/\\(?=[a-zA-Z/])/g, "").replace(/['"]/g, "")
}

// Extract string/template literals (including one nested level for bash python3 -c "...") and flattened argv arrays
// so `rm = re.match(...)` never false-triggers while `subprocess.run(["rm", "-rf", "./src"])` is caught.
export function extractShellStringsFromCode(code: string): string {
  const chunks: string[] = []
  const flatten = (s: string) =>
    s
      .replace(/["']\s*\+\s*["']/g, "")
      .replace(/["']\s*,\s*(?:\[\s*)?["']/g, " ")

  const literalPat = /"""([\s\S]*?)"""|'''([\s\S]*?)'''|`([\s\S]*?)`|"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'/g
  const collect = (src: string, depth: number) => {
    for (const variant of [src, flatten(src)]) {
      for (const m of variant.matchAll(literalPat)) {
        const val = m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5]
        if (val && val.trim()) {
          chunks.push(val)
          if (depth < 1 && /["'`]/.test(val)) {
            collect(val, depth + 1)
          }
        }
      }
    }
  }
  collect(code, 0)
  return chunks.join("\n")
}

export function summarizeEditPayload(toolName: string, input: Record<string, unknown>, paths: string[]): string {
  const compact = (s: string, max = MAX_EDIT_PREVIEW_CHARS) =>
    clipHeadTail(redactSecrets(s).replace(/\s+/g, " ").trim(), max)

  const rawPatch = typeof input.input === "string" ? input.input : typeof input._input === "string" ? input._input : ""
  if (rawPatch.trim()) {
    const lines = rawPatch.split(/\r?\n/)
    const headerLines = lines
      .map((l) => l.trim())
      .filter((l) => /^(?:@@:(?:open|find|rep|begin|end)|(?:\*{3}\s+(?:Update|Add|Delete|Edit|Move))|\u00B6|\[[^\]]+\]|(?:PUT|REM|MV)\b)/i.test(l))
    const openCount = lines.filter((l) => /^@@:open\b|^\*{3}\s+(?:Update|Add|Delete|Edit)\s+File:/i.test(l.trim())).length
    const opCount = lines.filter((l) => /^@@:find\b|^(?:PUT|REM|MV)\b|^@@\s/i.test(l.trim())).length

    if (paths.length === 0) {
      const keys = Object.keys(input).slice(0, 8).join(",") || "none"
      return `keys=[${keys}] excerpt=${JSON.stringify(compact(rawPatch, 180))}`
    }
    const metaParts: string[] = []
    if (openCount > 0) metaParts.push(`${openCount} file block${openCount === 1 ? "" : "s"}`)
    if (opCount > 0) metaParts.push(`${opCount} hunk${opCount === 1 ? "" : "s"}`)
    const meta = metaParts.length > 0 ? `${metaParts.join(", ")}; ` : ""
    const previewSrc = headerLines.length > 0 ? headerLines.slice(0, 6).join(" | ") : rawPatch
    return `${meta}excerpt=${JSON.stringify(compact(previewSrc, 180))}`
  }

  if (Array.isArray(input.ops) && input.ops.length > 0) {
    const ops = input.ops.slice(0, 3).map((item) => {
      if (typeof item !== "object" || item === null) return "op"
      const rec = item as Record<string, unknown>
      const pat = typeof rec.pat === "string" ? redactSecrets(rec.pat).replace(/\s+/g, " ").trim().slice(0, 60) : ""
      const out = typeof rec.out === "string" ? redactSecrets(rec.out).replace(/\s+/g, " ").trim().slice(0, 60) : ""
      if (pat || out) return `${pat} -> ${out}`
      return "op"
    })
    const more = input.ops.length > 3 ? ` (+${input.ops.length - 3} more)` : ""
    return compact(`ops=[${ops.join("; ")}]${more}`, MAX_EDIT_PREVIEW_CHARS)
  }

  if (Array.isArray(input.edits) && input.edits.length > 0) {
    const ops = input.edits.slice(0, 4).map((item) => {
      if (typeof item !== "object" || item === null) return "edit"
      const rec = item as Record<string, unknown>
      const op = typeof rec.op === "string" ? rec.op : rec.delete === true ? "delete" : "edit"
      const target =
        typeof rec.path === "string"
          ? rec.path
          : typeof rec.rename === "string"
            ? `-> ${rec.rename}`
            : ""
      return target ? `${op} ${target}` : op
    })
    const more = input.edits.length > 4 ? ` (+${input.edits.length - 4} more)` : ""
    return compact(`edits=[${ops.join(", ")}]${more}`, MAX_EDIT_PREVIEW_CHARS)
  }

  const oldText =
    typeof input.old_text === "string"
      ? input.old_text
      : typeof input.oldText === "string"
        ? input.oldText
        : typeof input.pattern === "string"
          ? input.pattern
          : ""
  const newText =
    typeof input.new_text === "string"
      ? input.new_text
      : typeof input.newText === "string"
        ? input.newText
        : typeof input.replacement === "string"
          ? input.replacement
          : ""
  if (oldText || newText) {
    const safeOld = redactSecrets(oldText).replace(/\s+/g, " ").trim().slice(0, 80)
    const safeNew = redactSecrets(newText).replace(/\s+/g, " ").trim().slice(0, 80)
    return compact(`replace "${safeOld}" -> "${safeNew}"`, MAX_EDIT_PREVIEW_CHARS)
  }

  if (paths.length === 0) {
    const keys = Object.keys(input).slice(0, 8).join(",") || "none"
    const redactVal = (v: unknown, depth = 0): unknown => {
      if (typeof v === "string") return redactSecrets(v)
      if (depth >= 2 || v === null || typeof v !== "object") return v
      if (Array.isArray(v)) return v.slice(0, 6).map((item) => redactVal(item, depth + 1))
      const out: Record<string, unknown> = {}
      for (const [k, val] of Object.entries(v as Record<string, unknown>).slice(0, 10)) {
        out[k] = redactVal(val, depth + 1)
      }
      return out
    }
    let snippet = ""
    try {
      snippet = JSON.stringify(redactVal(input))
    } catch {
      snippet = String(input)
    }
    return `keys=[${keys}] ${toolName}=${compact(snippet, 160)}`
  }

  return ""
}

export function stringifyToolInput(toolName: string, input: Record<string, unknown>, effectiveCwd: string): string {
  if (toolName === "bash" && typeof input.command === "string") {
    return input.cwd ? `(cwd=${effectiveCwd}) ${input.command}` : input.command
  }
  if (toolName === "eval") {
    const code = typeof input.code === "string" ? input.code : typeof input.expression === "string" ? input.expression : undefined
    if (code) return code
  }
  if (toolName === "write" || toolName === "edit" || toolName === "ast_edit") {
    const paths = extractTargetPaths(input)
    const size = typeof input.content === "string" ? `${input.content.length} chars` : toolName
    if (toolName === "write" && typeof input.content === "string" && paths.some((p) => hasNonFileUriScheme(p))) {
      const compact = redactSecrets(input.content).replace(/\s+/g, " ").trim()
      const valuePart = compact ? ` value=${JSON.stringify(compact.slice(0, 240))}` : " value=\"\""
      return `paths=[${paths.join(", ") || "(none)"}] (${size})${valuePart}`
    }
    if (toolName === "edit" || toolName === "ast_edit" || paths.length === 0) {
      const summary = summarizeEditPayload(toolName, input, paths)
      if (summary) {
        return `paths=[${paths.join(", ") || "(none)"}] (${size}) | ${summary}`
      }
    }
    return `paths=[${paths.join(", ") || "(none)"}] (${size})`
  }
  try {
    return JSON.stringify(input)
  } catch {
    return String(input)
  }
}

function stripUnbalancedEdgeGrouping(rawSeg: string): string {
  let s = rawSeg.trim()
  // Strip leading subshell/group/negation tokens produced when splitting compound lists like `(cd /x && rm -rf y)` or `! rm -f a`
  while (s.length > 0) {
    if (s[0] === "(") {
      s = s.slice(1).trimStart()
      continue
    }
    if ((s[0] === "{" || s[0] === "!") && (s.length === 1 || /\s/.test(s[1]))) {
      s = s.slice(1).trimStart()
      continue
    }
    break
  }
  // Strip trailing `)` or `}` ONLY when unmatched by an opening unquoted delimiter in this segment
  const countUnquoted = (text: string, open: string, close: string): number => {
    let bal = 0
    let q: "'" | '"' | null = null
    for (let k = 0; k < text.length; k++) {
      const c = text[k]
      if (q === "'") {
        if (c === "'") q = null
        continue
      }
      if (q === '"') {
        if (c === "\\" && k + 1 < text.length) {
          k++
          continue
        }
        if (c === '"') q = null
        continue
      }
      if (c === "\\" && k + 1 < text.length) {
        k++
        continue
      }
      if (c === "'" || c === '"') {
        q = c
        continue
      }
      if (c === open) bal++
      else if (c === close) bal--
    }
    return bal
  }
  while (s.endsWith(")") && countUnquoted(s, "(", ")") < 0) {
    s = s.slice(0, -1).trimEnd()
  }
  while (s.endsWith("}") && (s.length === 1 || /[\s;]/.test(s[s.length - 2])) && countUnquoted(s, "{", "}") < 0) {
    s = s.slice(0, -1).trimEnd()
  }
  return s
}

// while collecting output redirect targets cleanly (handles leading redirects, `2> /dev/null`, `>|`, `&>`, `$(...)`).
export function parseCommandTokens(rawSeg: string): ParsedCommand {
  const seg = stripUnbalancedEdgeGrouping(rawSeg)
  const words: ShellWord[] = []
  const redirectTargets: string[] = []
  let i = 0

  const readWord = (): ShellWord | null => {
    while (i < seg.length && /\s/.test(seg[i])) i++
    if (i >= seg.length) return null
    let raw = ""
    let unquoted = ""
    let quote: "'" | '"' | null = null
    let parenDepth = 0
    while (i < seg.length) {
      const ch = seg[i]
      const next = seg[i + 1]
      if (quote === "'") {
        raw += ch
        if (ch === "'") quote = null
        else unquoted += ch
        i++
        continue
      }
      if (quote === '"') {
        if (ch === "\\" && next !== undefined && (next === '"' || next === "\\" || next === "$" || next === "`")) {
          raw += ch + next
          unquoted += next
          i += 2
          continue
        }
        raw += ch
        if (ch === '"') quote = null
        else unquoted += ch
        i++
        continue
      }
      if (ch === "\\" && next !== undefined) {
        raw += ch + next
        unquoted += next
        i += 2
        continue
      }
      if (ch === "$" && next === "(") {
        parenDepth++
        raw += "$("
        unquoted += "$("
        i += 2
        continue
      }
      if (parenDepth > 0) {
        if (ch === "(") parenDepth++
        else if (ch === ")") parenDepth--
        raw += ch
        unquoted += ch
        i++
        continue
      }
      if (ch === "'" || ch === '"') {
        quote = ch
        raw += ch
        i++
        continue
      }
      if (/\s/.test(ch)) break
      // Stop word before unquoted redirection operator unless part of a bare word like fd-prefixed handled below
      if (ch === ">" || ch === "<") {
        if (/^[0-9&]*$/.test(raw)) break
        break
      }
      raw += ch
      unquoted += ch
      i++
    }
    return raw ? { raw, unquoted } : null
  }

  while (i < seg.length) {
    while (i < seg.length && /\s/.test(seg[i])) i++
    if (i >= seg.length) break

    // Detect optional fd prefix (`1`, `2`, `&`) immediately followed by `>` or `<`
    let opStart = i
    if (/[0-9&]/.test(seg[opStart])) {
      let k = opStart
      while (k < seg.length && /[0-9]/.test(seg[k])) k++
      if (seg[opStart] === "&") k = opStart + 1
      if (seg[k] === ">" || seg[k] === "<") {
        opStart = k
      }
    }

    const ch = seg[opStart]
    const next = seg[opStart + 1]
    if (ch === ">" && next !== "(") {
      let j = opStart + 1
      if (seg[j] === ">" || seg[j] === "|") j++
      if (seg[j] === "&") {
        let k = j + 1
        while (k < seg.length && (seg[k] === " " || seg[k] === "\t")) k++
        if (/^[0-9-]/.test(seg[k] ?? "")) {
          // fd duplication like 2>&1 or >&-
          i = k + 1
          while (i < seg.length && /[0-9-]/.test(seg[i])) i++
          continue
        }
        j = k
      }
      i = j
      const targetWord = readWord()
      if (targetWord && targetWord.unquoted && targetWord.unquoted !== "/dev/null") {
        redirectTargets.push(targetWord.unquoted)
      }
      continue
    }
    if (ch === "<" && next !== "(") {
      let j = opStart + 1
      if (seg[j] === "<") {
        j++
        if (seg[j] === "<" || seg[j] === "-") j++
      } else if (seg[j] === ">" || seg[j] === "&") {
        j++
      }
      const isReadWrite = seg[opStart + 1] === ">"
      i = j
      const targetWord = readWord()
      if (isReadWrite && targetWord && targetWord.unquoted && targetWord.unquoted !== "/dev/null") {
        redirectTargets.push(targetWord.unquoted)
      }
      continue
    }

    const w = readWord()
    if (w) {
      words.push(w)
    } else {
      i++
    }
  }
  return { words, redirectTargets }
}

export function lineHasExecutableHeredocConsumer(line: string): boolean {
  const pipes = splitShellStatements(line)
  for (const pipe of pipes) {
    for (const seg of pipe) {
      const { words } = parseCommandTokens(seg)
      const cmdIdx = skipLeadingWrappers(words)
      if (cmdIdx < words.length) {
        const bin = basename(words[cmdIdx].unquoted).toLowerCase()
        if (HEREDOC_EXEC_BINS.has(bin)) return true
      }
    }
  }
  return false
}

export function stripHeredocBodies(script: string): { outer: string; execBodies: string[]; expandingBodies: string[] } {
  const lines = script.split(/\r?\n/)
  const outerLines: string[] = []
  const execBodies: string[] = []
  const expandingBodies: string[] = []
  const pending: { delim: string; stripTabs: boolean; quoted: boolean; isExec: boolean; lines: string[] }[] = []

  const findHeredocsOnLine = (line: string): { delim: string; stripTabs: boolean; quoted: boolean }[] => {
    const found: { delim: string; stripTabs: boolean; quoted: boolean }[] = []
    let quote: "'" | '"' | null = null
    for (let i = 0; i < line.length; i++) {
      const ch = line[i]
      const next = line[i + 1]
      if (quote === "'") {
        if (ch === "'") quote = null
        continue
      }
      if (quote === '"') {
        if (ch === "\\" && next !== undefined) {
          i++
          continue
        }
        if (ch === '"') quote = null
        continue
      }
      if (ch === "\\" && next !== undefined) {
        i++
        continue
      }
      if (ch === "'" || ch === '"') {
        quote = ch
        continue
      }
      if (ch === "#" && (i === 0 || /\s/.test(line[i - 1] ?? ""))) break
      if (ch === "<" && next === "<" && line[i + 2] !== "<" && line[i - 1] !== "<") {
        let j = i + 2
        let stripTabs = false
        if (line[j] === "-") {
          stripTabs = true
          j++
        }
        while (j < line.length && (line[j] === " " || line[j] === "\t")) j++
        let delim = ""
        let quoted = false
        // Support wholly or partially quoted/escaped delimiters like 'EOF', "EOF", \EOF, E"OF"
        while (j < line.length && !/[\s;&|<>()]/.test(line[j])) {
          const c = line[j]
          if (c === "'" || c === '"') {
            quoted = true
            const q = c
            j++
            while (j < line.length && line[j] !== q) delim += line[j++]
            if (line[j] === q) j++
          } else if (c === "\\" && j + 1 < line.length) {
            quoted = true
            j++
            delim += line[j++]
          } else {
            delim += line[j++]
          }
        }
        if (delim) found.push({ delim, stripTabs, quoted })
        i = j - 1
      }
    }
    return found
  }

  for (const line of lines) {
    if (pending.length > 0) {
      const cur = pending[0]
      const candidate = cur.stripTabs ? line.replace(/^\t+/, "") : line
      if (candidate === cur.delim) {
        if (cur.lines.length > 0) {
          const body = cur.lines.join("\n")
          if (cur.isExec) execBodies.push(body)
          if (!cur.quoted) expandingBodies.push(body)
        }
        pending.shift()
      } else {
        cur.lines.push(line)
      }
      continue
    }
    outerLines.push(line)
    const docs = findHeredocsOnLine(line)
    if (docs.length > 0) {
      const isExec = lineHasExecutableHeredocConsumer(line)
      for (const d of docs) {
        pending.push({ delim: d.delim, stripTabs: d.stripTabs, quoted: d.quoted, isExec, lines: [] })
      }
    }
  }
  // Unclosed heredoc: fail safe and include collected body
  for (const cur of pending) {
    if (cur.lines.length > 0) {
      const body = cur.lines.join("\n")
      if (cur.isExec) execBodies.push(body)
      if (!cur.quoted) expandingBodies.push(body)
    }
  }
  return { outer: outerLines.join("\n"), execBodies, expandingBodies }
}

export function stripBalancedOuterGroup(s: string): string {
  let out = s.trim()
  while (out.length >= 2) {
    const first = out[0]
    const last = out[out.length - 1]
    if ((first === "(" && last === ")") || (first === "{" && last === "}")) {
      // Verify the opening delimiter matches the final character (don't corrupt `foo $(bar)`)
      let depth = 0
      let q: "'" | '"' | null = null
      let matchedAtEnd = true
      for (let i = 0; i < out.length; i++) {
        const c = out[i]
        if (q === "'") {
          if (c === "'") q = null
          continue
        }
        if (q === '"') {
          if (c === "\\" && i + 1 < out.length) {
            i++
            continue
          }
          if (c === '"') q = null
          continue
        }
        if (c === "\\" && i + 1 < out.length) {
          i++
          continue
        }
        if (c === "'" || c === '"') {
          q = c
          continue
        }
        if (c === first) depth++
        else if (c === last) {
          depth--
          if (depth === 0 && i < out.length - 1) {
            matchedAtEnd = false
            break
          }
        }
      }
      if (matchedAtEnd && depth === 0) {
        out = out.slice(1, -1).trim()
        continue
      }
    }
    break
  }
  return out
}

export function splitShellStatements(script: string): string[][] {
  const pipelines: string[][] = []
  let curPipe: string[] = []
  let cur = ""
  let quote: "'" | '"' | null = null
  let parenDepth = 0
  let pendingPipe = false

  const flushCmd = () => {
    const t = stripBalancedOuterGroup(cur)
    if (t) curPipe.push(t)
    cur = ""
  }
  const flushPipe = () => {
    flushCmd()
    if (curPipe.length > 0) pipelines.push(curPipe)
    curPipe = []
    pendingPipe = false
  }

  for (let i = 0; i < script.length; i++) {
    const ch = script[i]
    const prev = script[i - 1]
    const next = script[i + 1]
    if (quote === "'") {
      cur += ch
      if (ch === "'") quote = null
      continue
    }
    if (quote === '"') {
      if (ch === "\\" && next !== undefined) {
        cur += ch + next
        i++
        continue
      }
      cur += ch
      if (ch === '"') quote = null
      continue
    }
    if (ch === "\\" && next !== undefined) {
      cur += ch + next
      pendingPipe = false
      i++
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      cur += ch
      pendingPipe = false
      continue
    }
    if (ch === "$" && next === "(") {
      parenDepth++
      cur += "$("
      pendingPipe = false
      i++
      continue
    }
    if ((ch === "<" || ch === ">") && next === "(") {
      parenDepth++
      cur += ch + "("
      pendingPipe = false
      i++
      continue
    }
    if (parenDepth > 0) {
      if (ch === "(") parenDepth++
      else if (ch === ")") parenDepth--
      cur += ch
      continue
    }
    if (ch === "#" && (cur.trim() === "" || /\s/.test(prev ?? ""))) {
      while (i < script.length && script[i] !== "\n") i++
      if (!pendingPipe || cur.trim() !== "") flushPipe()
      continue
    }
    if (ch === "\n" || ch === "\r") {
      // POSIX/Bash allows newlines immediately after `|` or `|&` to continue the pipeline
      if (pendingPipe && cur.trim() === "") continue
      flushPipe()
      continue
    }
    if (ch === ";") {
      flushPipe()
      continue
    }
    if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
      flushPipe()
      i++
      continue
    }
    // Preserve clobber redirect `>|` (do NOT split on `|` preceded by `>`)
    if (ch === "|" && prev === ">") {
      cur += ch
      continue
    }
    // Bash pipe stdout+stderr `|&`
    if (ch === "|" && next === "&") {
      flushCmd()
      pendingPipe = true
      i++
      continue
    }
    if (ch === "|") {
      flushCmd()
      pendingPipe = true
      continue
    }
    // Standalone background separator `&` (preserve `>&`, `<&`, `&>`)
    if (ch === "&" && prev !== ">" && prev !== "<" && next !== ">") {
      flushPipe()
      continue
    }
    if (!/\s/.test(ch)) pendingPipe = false
    cur += ch
  }
  flushPipe()
  return pipelines
}

export function extractCommandSubstitutions(script: string): string[] {
  const subs: string[] = []
  let quote: "'" | '"' | null = null
  for (let i = 0; i < script.length; i++) {
    const ch = script[i]
    const next = script[i + 1]
    if (quote === "'") {
      if (ch === "'") quote = null
      continue
    }
    if (ch === "\\" && next !== undefined) {
      i++
      continue
    }
    if (ch === "'" && quote === null) {
      quote = "'"
      continue
    }
    if (ch === '"') {
      quote = quote === '"' ? null : '"'
      continue
    }
    if (((ch === "$" && script[i + 2] !== "(") || ch === "<" || ch === ">") && next === "(") {
      let depth = 1
      let innerQ: "'" | '"' | null = null
      let j = i + 2
      const start = j
      for (; j < script.length && depth > 0; j++) {
        const c = script[j]
        const n = script[j + 1]
        if (innerQ === "'") {
          if (c === "'") innerQ = null
          continue
        }
        if (c === "\\" && n !== undefined) {
          j++
          continue
        }
        if (c === "'" && innerQ === null) {
          innerQ = "'"
          continue
        }
        if (c === '"') {
          innerQ = innerQ === '"' ? null : '"'
          continue
        }
        if (innerQ === null) {
          if (c === "(") depth++
          else if (c === ")") depth--
        }
      }
      const body = script.slice(start, depth === 0 ? j - 1 : j).trim()
      if (body) subs.push(body)
      i = j - 1
      continue
    }
    if (ch === "`") {
      let j = i + 1
      const start = j
      for (; j < script.length; j++) {
        if (script[j] === "\\" && j + 1 < script.length) {
          j++
          continue
        }
        if (script[j] === "`") break
      }
      const body = script.slice(start, j).trim()
      if (body) subs.push(body)
      i = j
    }
  }
  return subs
}

export function skipLeadingWrappers(words: ShellWord[]): number {
  let idx = 0
  while (idx < words.length) {
    const w = words[idx].unquoted
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      idx++
      continue
    }
    if (["sudo", "env", "command", "builtin", "exec", "nohup", "time", "nice", "if", "then", "elif", "else", "do"].includes(w)) {
      idx++
      while (idx < words.length && words[idx].unquoted.startsWith("-")) {
        const flag = words[idx].unquoted
        idx++
        if (flag === "--") break
        if (
          (w === "sudo" && ["-u", "-g", "-C", "-h", "-p"].includes(flag)) ||
          (w === "nice" && flag === "-n") ||
          (w === "env" && ["-u", "-C", "-S"].includes(flag))
        ) {
          idx++
        }
      }
      continue
    }
    if (w === "timeout") {
      idx++
      while (idx < words.length && words[idx].unquoted.startsWith("-")) {
        const flag = words[idx].unquoted
        idx++
        if (flag === "--") break
        if (["-s", "--signal", "-k", "--kill-after"].includes(flag)) idx++
      }
      if (idx < words.length) idx++ // duration
      continue
    }
    break
  }
  return idx
}


export function isUnsafeSshOption(opt: string): boolean {
  const trimmed = opt.trim()
  const m = trimmed.match(SSH_UNSAFE_OPT_PAT)
  if (!m) return false
  const key = m[0].toLowerCase()
  const rest = trimmed.slice(m[0].length)
  const sep = rest.match(/^(?:\s*=\s*|\s+)(.*)$/)
  if (!sep) return true
  const val = sep[1].trim().toLowerCase()
  if ((key === "controlpath" || key === "proxycommand" || key === "remotecommand" || key === "localcommand") && val === "none") {
    return false
  }
  if ((key === "controlmaster" || key === "permitlocalcommand") && val === "no") {
    return false
  }
  return true
}

export function parseSshCommandWords(words: ShellWord[], cmdIdx: number): ParsedRemoteInvocation {
  let i = cmdIdx + 1
  let port: string | undefined
  let logFile: string | undefined
  let hasUnsafeOption = false
  const checkOptVal = (flag: string, val?: string) => {
    if (flag === "p") port = val
    if (flag === "E") {
      logFile = val
      hasUnsafeOption = true
    }
    if (SSH_UNSAFE_FLAGS.has(flag)) hasUnsafeOption = true
    if (flag === "o" && (!val || isUnsafeSshOption(val))) {
      hasUnsafeOption = true
    }
  }
  while (i < words.length) {
    const w = words[i].unquoted
    if (w === "--") {
      i++
      break
    }
    if (!w.startsWith("-") || w === "-") break
    const body = w.slice(1)
    if (body.length === 1 && SSH_VALUE_FLAGS.has(body)) {
      checkOptVal(body, words[i + 1]?.unquoted)
      i += 2
      continue
    }
    let consumesNext = false
    for (let k = 0; k < body.length; k++) {
      const f = body[k]
      if (SSH_UNSAFE_FLAGS.has(f)) hasUnsafeOption = true
      if (SSH_VALUE_FLAGS.has(f)) {
        const attached = body.slice(k + 1)
        if (attached) {
          checkOptVal(f, attached)
        } else {
          consumesNext = true
          checkOptVal(f, words[i + 1]?.unquoted)
        }
        break
      }
      if (!SSH_BOOL_FLAGS.has(f)) {
        hasUnsafeOption = true
        break
      }
    }
    i += consumesNext ? 2 : 1
  }
  const dest = words[i]?.unquoted
  let remoteCmd: string | undefined
  if (i + 1 < words.length) {
    // OpenSSH joins remote command arguments AFTER local quote removal
    const joined = words
      .slice(i + 1)
      .map((w) => w.unquoted)
      .join(" ")
      .trim()
    if (joined && !/^(?:\/[\w./-]*\/)?(?:ba|z|da)?sh\s+-s\s*$/.test(joined)) {
      remoteCmd = joined
    }
  }
  return { bin: "ssh", dest, port, remoteCmd, logFile, hasUnsafeOption }
}

function extractHereStringsFromSegment(seg: string): string[] {
  const out: string[] = []
  let quote: "'" | '"' | null = null
  for (let i = 0; i < seg.length; i++) {
    const ch = seg[i]
    const next = seg[i + 1]
    if (quote === "'") {
      if (ch === "'") quote = null
      continue
    }
    if (quote === '"') {
      if (ch === "\\" && next !== undefined) {
        i++
        continue
      }
      if (ch === '"') quote = null
      continue
    }
    if (ch === "\\" && next !== undefined) {
      i++
      continue
    }
    if (ch === "'" || ch === '"') {
      quote = ch
      continue
    }
    if (ch === "<" && next === "<" && seg[i + 2] === "<") {
      const rest = seg.slice(i + 3).trimStart()
      const parsed = parseCommandTokens(rest)
      const val = parsed.words[0]?.unquoted?.trim()
      if (val) out.push(val)
      i += 2
    }
  }
  return out
}

const SHELL_EXEC_BIN_PAT = /^(?:ba|z|da)?sh$/

export function extractSshAndShSubcommands(script: string): { sshRemote: string[]; shDashC: string[] } {
  const sshRemote: string[] = []
  const shDashC: string[] = []
  const pipelines = splitShellStatements(script)

  for (const pipe of pipelines) {
    for (const seg of pipe) {
      const { words } = parseCommandTokens(seg)
      const cmdIdx = skipLeadingWrappers(words)
      if (cmdIdx >= words.length) continue
      const bin = basename(words[cmdIdx].unquoted).toLowerCase()

      if (bin === "ssh") {
        const parsed = parseSshCommandWords(words, cmdIdx)
        if (parsed.remoteCmd) sshRemote.push(parsed.remoteCmd)
      } else if (SHELL_EXEC_BIN_PAT.test(bin)) {
        for (let i = cmdIdx + 1; i < words.length; i++) {
          const w = words[i].unquoted
          if (w === "--") break
          if (!w.startsWith("-")) break
          if (w === "-c" || (/^-[a-zA-Z]+$/.test(w) && w.includes("c"))) {
            const body = words[i + 1]?.unquoted?.trim()
            if (body) shDashC.push(body)
            break
          }
        }
        for (const hs of extractHereStringsFromSegment(seg)) {
          shDashC.push(hs)
        }
      } else if (bin === "eval") {
        const body = words
          .slice(cmdIdx + 1)
          .map((w) => w.unquoted)
          .join(" ")
          .trim()
        if (body) shDashC.push(body)
      } else if (bin === "xargs") {
        const xargsValFlags = new Set([
          "-I",
          "-L",
          "-n",
          "-P",
          "-s",
          "-d",
          "-E",
          "-a",
          "-J",
          "-R",
          "-S",
          "--replace",
          "--max-lines",
          "--max-args",
          "--max-procs",
          "--max-chars",
          "--delimiter",
          "--eof",
          "--arg-file",
        ])
        let i = cmdIdx + 1
        while (i < words.length) {
          const w = words[i].unquoted
          if (w === "--") {
            i++
            break
          }
          if (!w.startsWith("-") || w === "-") break
          if (xargsValFlags.has(w)) {
            i += 2
            continue
          }
          i++
        }
        if (i < words.length) {
          const inner = words
            .slice(i)
            .map((w) => w.raw)
            .join(" ")
            .trim()
          if (inner) shDashC.push(inner)
        }
      } else if (bin === "find") {
        for (let i = cmdIdx + 1; i < words.length; i++) {
          const w = words[i].unquoted
          if (w === "-exec" || w === "-execdir" || w === "-ok" || w === "-okdir") {
            const cmdParts: string[] = []
            let j = i + 1
            for (; j < words.length; j++) {
              const tok = words[j].unquoted
              if (tok === ";" || tok === "+") break
              cmdParts.push(words[j].raw)
            }
            const inner = cmdParts.join(" ").trim()
            if (inner) shDashC.push(inner)
            i = j
          }
        }
      }
    }

    // Extract literal shell stdin piped into a shell sink (e.g. `echo 'git reset --hard' | sh`, `printf 'rm -rf x\n' | bash`)
    if (pipe.length > 1) {
      const hasShellSink = pipe.slice(1).some((seg) => {
        const { words } = parseCommandTokens(seg)
        const idx = skipLeadingWrappers(words)
        if (idx >= words.length) return false
        const b = basename(words[idx].unquoted).toLowerCase()
        return SHELL_EXEC_BIN_PAT.test(b) || b === "eval"
      })
      if (hasShellSink) {
        for (const upstream of pipe.slice(0, -1)) {
          const { words } = parseCommandTokens(upstream)
          const idx = skipLeadingWrappers(words)
          if (idx >= words.length) continue
          const upBin = basename(words[idx].unquoted).toLowerCase()
          if (upBin === "echo" || upBin === "printf") {
            const argVals = words
              .slice(idx + 1)
              .filter((w) => !(upBin === "echo" && /^-[neE]+$/.test(w.unquoted)))
              .map((w) => w.unquoted.trim())
              .filter(Boolean)
            const joinedArgs = argVals.join(" ").trim()
            if (joinedArgs) shDashC.push(joinedArgs)
            if (upBin === "printf" && argVals.length > 1) {
              for (const a of argVals.slice(1)) shDashC.push(a)
            }
          } else {
            for (const lit of extractShellStringsFromCode(upstream).split(/\r?\n/)) {
              if (lit.trim()) shDashC.push(lit.trim())
            }
          }
        }
      }
    }
  }
  return { sshRemote, shDashC }
}

export function collectNestedExecutableScripts(cmd: string, depth = 0): string[] {
  if (depth > 2) return []
  const out: string[] = []
  const { outer, execBodies, expandingBodies } = stripHeredocBodies(cmd)
  const { sshRemote, shDashC } = extractSshAndShSubcommands(outer)
  const direct = [...sshRemote, ...shDashC, ...extractCommandSubstitutions(outer)]
  for (const s of direct) {
    out.push(s)
    out.push(...collectNestedExecutableScripts(s, depth + 1))
  }
  for (const body of execBodies) {
    out.push(body)
    out.push(...collectNestedExecutableScripts(body, depth + 1))
  }
  for (const body of expandingBodies) {
    for (const sub of extractCommandSubstitutions(body)) {
      out.push(sub)
      out.push(...collectNestedExecutableScripts(sub, depth + 1))
    }
  }
  return out
}

export function stripSingleQuotedRegions(text: string): string {
  let out = ""
  let quote: "'" | '"' | null = null
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    const next = text[i + 1]
    if (quote === "'") {
      if (ch === "'") quote = null
      continue
    }
    if (quote === '"') {
      if (ch === "\\" && next !== undefined) {
        out += ch + next
        i++
        continue
      }
      if (ch === '"') quote = null
      out += ch
      continue
    }
    if (ch === "\\" && next !== undefined) {
      out += ch + next
      i++
      continue
    }
    if (ch === "'") {
      quote = "'"
      continue
    }
    if (ch === '"') {
      quote = '"'
      out += ch
      continue
    }
    out += ch
  }
  return out
}
