// Secret redaction and text clipping utilities for audit logs, UI cards, and judge inputs.

export function clipHeadTail(text: string, maxChars: number): string {
  const s = text.trim()
  if (s.length <= maxChars) return s
  const half = Math.floor((maxChars - 7) / 2)
  return `${s.slice(0, half)}\n[...]\n${s.slice(-half)}`
}

export function buildContextualPreview(text: string, maxChars: number, matchOffset?: number): string {
  const s = text.trim()
  if (s.length <= maxChars) return s
  if (typeof matchOffset === "number" && matchOffset >= 0 && matchOffset < s.length) {
    const start = Math.max(0, matchOffset - 160)
    const end = Math.min(s.length, matchOffset + 240)
    const windowStr = s.slice(start, end)
    const prefix = start > 0 ? `${s.slice(0, Math.min(100, start))}\n[...]\n` : ""
    const suffix = end < s.length ? `\n[...]\n${s.slice(Math.max(end, s.length - 80))}` : ""
    return `${prefix}${windowStr}${suffix}`
  }
  return clipHeadTail(s, maxChars)
}

export function redactSecrets(text: string): string {
  // Handle nested balanced $(...) in secret assignments cleanly before regex passes
  const redactBalancedCmdSubAssigns = (s: string): string => {
    const assignRe =
      /\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|PWD|API_?KEY|AUTH|CREDENTIAL|COOKIE|PRIVATE)[A-Z0-9_]*)\s*=\s*\$\(/gi
    let out = ""
    let lastIdx = 0
    let m: RegExpExecArray | null
    while ((m = assignRe.exec(s)) !== null) {
      out += s.slice(lastIdx, m.index)
      let depth = 1
      let q: "'" | '"' | null = null
      let j = assignRe.lastIndex
      for (; j < s.length && depth > 0; j++) {
        const c = s[j]
        const n = s[j + 1]
        if (q === "'") {
          if (c === "'") q = null
          continue
        }
        if (c === "\\" && n !== undefined) {
          j++
          continue
        }
        if (c === "'" && q === null) {
          q = "'"
          continue
        }
        if (c === '"') {
          q = q === '"' ? null : '"'
          continue
        }
        if (q === null) {
          if (c === "(") depth++
          else if (c === ")") depth--
        }
      }
      out += `${m[1]}=[REDACTED]`
      lastIdx = j
      assignRe.lastIndex = j
    }
    return lastIdx === 0 ? s : out + s.slice(lastIdx)
  }

  return redactBalancedCmdSubAssigns(text)
    .replace(
      /\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|PWD|API_?KEY|AUTH|CREDENTIAL|COOKIE|PRIVATE)[A-Z0-9_]*)\s*=\s*(?:'[^']*'|"[^"\\]*(?:\\.[^"\\]*)*"|[^\s'"();&|]+)/gi,
      "$1=[REDACTED]",
    )
    .replace(/(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s"']+/gi, "$1[REDACTED]")
    .replace(/(X-Api-Key\s*:\s*)[^\s"']+/gi, "$1[REDACTED]")
    .replace(/(\s--(?:token|password|passwd|api-?key|secret|auth-?token)(?:\s+|=))(?:'[^']*'|"[^"\\]*(?:\\.[^"\\]*)*"|[^\s'"();&|]+)/gi, "$1[REDACTED]")
    .replace(/(\s-u\s+[^\s:'"]+:)(?:'[^']*'|"[^"\\]*(?:\\.[^"\\]*)*"|\S+)/g, "$1[REDACTED]")
    .replace(/((?:https?|postgres(?:ql)?|mysql|redis|mongodb|amqp|ftp):\/\/[^:@\s/]+:)[^@\s/]+(@)/gi, "$1[REDACTED]$2")
    .replace(
      /\b(?:ops_[A-Za-z0-9_.-]{8,}|op_(?!token\b)[A-Za-z0-9_.-]{8,}|sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_-]{8,}|gho_[A-Za-z0-9_-]{8,}|github_pat_[A-Za-z0-9_-]{8,}|glpat-[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16})[A-Za-z0-9_.-]*/g,
      "[REDACTED_TOKEN]",
    )
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]")
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "[REDACTED_PEM]")
    .replace(
      /("(?:token|password|secret|api_?key|authorization|cookie|private_?key|credential)"\s*:\s*)"[^"\\]*(?:\\.[^"\\]*)*"/gi,
      '$1"[REDACTED]"',
    )
}

export function clipTailBiased(text: string, maxChars: number): string {
  const s = text.trim()
  if (s.length <= maxChars) return s
  const head = Math.min(150, Math.floor(maxChars * 0.22))
  const tail = maxChars - head - 7
  return `${s.slice(0, head)}\n[...]\n${s.slice(-tail)}`
}
