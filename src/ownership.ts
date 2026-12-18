// tool_result-verified session artifact/container/process ownership tracking and user context builder.
import { existsSync } from "node:fs"
import { basename } from "node:path"
import { getActivePolicy, isProtectedPath } from "./config.ts"
import {
  parseCommandTokens,
  skipLeadingWrappers,
  splitShellStatements,
  stripHeredocBodies,
} from "./shell.ts"
import { extractTargetPaths, hasNonFileUriScheme, resolveRealTarget } from "./paths.ts"
import { QUALIFIED_CONFIRMATION_PAT, SHORT_CONFIRMATION_PAT } from "./profiles.ts"
import { clipHeadTail, clipTailBiased, redactSecrets } from "./redact.ts"
import {
  MAX_AGENT_THINKING_CHARS,
  MAX_CURRENT_MSG_CHARS,
  MAX_DELEGATED_TASK_CHARS,
  MAX_PENDING_CALLS,
  MAX_PRIOR_MSG_CHARS,
  MAX_PRIOR_USER_MSGS,
  MAX_PROPOSAL_CHARS,
  MAX_RECENT_ACTIONS,
  MAX_SHORT_CONFIRM_CHARS,
  addBounded,
  type PendingArtifactBatch,
  type UserJudgeContext,
} from "./types.ts"

const mainUserPrompts: string[] = []
let lastMainAssistantText = ""
let lastMainSessionManager: { getBranch?: () => unknown[]; getEntries?: () => unknown[] } | null = null
const sessionCreatedPaths = new Set<string>()
const pendingArtifactsByCallId = new Map<string, PendingArtifactBatch>()

function collectBranchPromptViews(branchEntries: unknown[]): {
  humanMsgs: string[]
  nonHumanMsgs: Set<string>
} {
  const humanMsgs: string[] = []
  const nonHumanMsgs = new Set<string>()
  for (let i = branchEntries.length - 1; i >= 0; i--) {
    const entry = branchEntries[i] as {
      type?: string
      message?: { role?: string; attribution?: string; synthetic?: boolean; content?: unknown }
    }
    if (entry?.type !== "message") continue
    const role = entry.message?.role
    if (role === "developer") {
      const txt = extractTextFromMessageContent(entry.message?.content)
      if (txt) nonHumanMsgs.add(txt)
      continue
    }
    if (role !== "user") continue
    const txt = extractTextFromMessageContent(entry.message?.content)
    if (!txt) continue
    if (entry.message?.attribution === "agent" || entry.message?.synthetic === true) {
      nonHumanMsgs.add(txt)
      continue
    }
    if (humanMsgs.length < MAX_PRIOR_USER_MSGS + 1) {
      humanMsgs.unshift(txt)
    }
  }
  return { humanMsgs, nonHumanMsgs }
}

export function recordMainTurnStart(
  prompt: string,
  branchEntries: unknown[],
  opts?: {
    synthetic?: boolean
    attribution?: string
    sessionManager?: { getBranch?: () => unknown[]; getEntries?: () => unknown[] }
  },
): void {
  if (opts?.sessionManager) {
    lastMainSessionManager = opts.sessionManager
  }
  const { humanMsgs, nonHumanMsgs } = collectBranchPromptViews(branchEntries)
  const trimmed = prompt.trim()
  const isNonHumanEvent = opts?.synthetic === true || opts?.attribution === "agent"
  if (trimmed && !isNonHumanEvent && !nonHumanMsgs.has(trimmed)) {
    mainUserPrompts.push(trimmed)
    if (mainUserPrompts.length > 6) mainUserPrompts.shift()
  } else if (mainUserPrompts.length === 0 && humanMsgs.length > 0) {
    for (const m of humanMsgs) mainUserPrompts.push(m)
  }
  for (let i = branchEntries.length - 1; i >= 0; i--) {
    const entry = branchEntries[i] as { type?: string; message?: { role?: string; content?: unknown } }
    if (entry?.type === "message" && entry.message?.role === "assistant") {
      const txt = extractTextFromMessageContent(entry.message.content)
      if (txt) {
        lastMainAssistantText = txt
        break
      }
    }
  }
}

export function resetOwnershipState(): void {
  sessionCreatedPaths.clear()
  pendingArtifactsByCallId.clear()
  mainUserPrompts.length = 0
  lastMainAssistantText = ""
  lastMainSessionManager = null
}

export function extractTextFromMessageContent(content: unknown): string {
  if (typeof content === "string") return content.trim()
  if (!Array.isArray(content)) return ""
  return content
    .filter(
      (c): c is { type: string; text: string } =>
        typeof c === "object" &&
        c !== null &&
        (c as { type?: string }).type === "text" &&
        typeof (c as { text?: string }).text === "string",
    )
    .map((c) => c.text)
    .join("\n")
    .trim()
}

const SUMMARY_HEADING_LINE_PAT = /^\*\*[^*\n]{1,120}\*\*$/

export function isSummaryHeadingOnly(text: string): boolean {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
  return lines.length > 0 && lines.every((l) => SUMMARY_HEADING_LINE_PAT.test(l))
}

export function extractThinkingFromMessageContent(content: unknown): string {
  if (!Array.isArray(content)) return ""
  const parts: string[] = []
  for (const c of content) {
    if (typeof c !== "object" || c === null) continue
    const block = c as { type?: string; thinking?: unknown; text?: unknown; summary?: unknown }
    if (block.type !== "thinking") continue
    const txt = typeof block.thinking === "string" ? block.thinking : typeof block.text === "string" ? block.text : ""
    const trimmed = txt.trim()
    if (!trimmed) continue
    // Provider-generated summary-only headings (e.g. `**Checking layout**` with `summary: true`) carry no reasoning prose
    // and cause false Stage 2 coherence vetoes; full reasoning (`summary` absent/false) and detailed summaries are preserved.
    if (block.summary === true && isSummaryHeadingOnly(trimmed)) continue
    parts.push(trimmed)
  }
  return parts.join("\n").trim()
}

export function summarizeToolCallForHistory(name: string, args: unknown): string {
  const obj = typeof args === "object" && args !== null ? (args as Record<string, unknown>) : {}
  if (name === "bash" && typeof obj.command === "string") {
    const oneLine = redactSecrets(obj.command).replace(/\s+/g, " ").trim()
    return `bash: ${clipHeadTail(oneLine, 120)}`
  }
  if (name === "write" || name === "edit" || name === "read" || name === "ast_edit") {
    const paths = extractTargetPaths(obj)
    if (paths.length > 0) return `${name}: ${paths.join(", ").slice(0, 120)}`
  }
  if (name === "eval") {
    const code = typeof obj.code === "string" ? obj.code : typeof obj.expression === "string" ? obj.expression : ""
    if (code) return `eval: ${clipHeadTail(redactSecrets(code).replace(/\s+/g, " "), 100)}`
  }
  const compact = redactSecrets(JSON.stringify(obj)).replace(/\s+/g, " ")
  return `${name}: ${clipHeadTail(compact, 100)}`
}

// Concrete literal local file/dir creations in `eval` (verified via !existsSync before + toolCallId + isError=false + existsSync after)
const EVAL_LITERAL_CREATE_PAT =
  /(?:(?<![.\w$])write\s*\(\s*[rRbB]?['"`]([^'"`\n]+)['"`]|\bopen\s*\(\s*[rRbB]?['"]([^'"\n]+)['"]\s*,\s*(?:mode\s*=\s*)?['"][rbtU]*[wax+][rwxabt+U]*['"]|\bPath\s*\(\s*[rRbB]?['"]([^'"\n]+)['"]\s*\)\s*\.(?:write_text|write_bytes|touch|mkdir)\s*\(|\bPath\s*\(\s*[rRbB]?['"]([^'"\n]+)['"]\s*\)\s*\.open\s*\(\s*(?:mode\s*=\s*)?['"][rbtU]*[wax+][rwxabt+U]*['"]|\bos\.(?:mkdir|makedirs)\s*\(\s*[rRbB]?['"]([^'"\n]+)['"]|\b(?:(?:fs(?:\.promises)?\.)?(?:writeFile(?:Sync)?|appendFile(?:Sync)?|mkdir(?:Sync)?|openSync|createWriteStream)|Bun\.write|Deno\.(?:write(?:TextFile|File)?(?:Sync)?|mkdir(?:Sync)?))\s*\(\s*['"`]([^'"`\n]+)['"`])/g

export function collectPendingArtifacts(
  toolName: string,
  input: Record<string, unknown>,
  cwd: string,
  effectiveCwd: string,
): PendingArtifactBatch {
  const paths: string[] = []
  const policy = getActivePolicy()

  // Capture ONLY brand-new local files/folders verified via !existsSync BEFORE execution (pre-existing files are never added)
  if (toolName === "write") {
    for (const p of extractTargetPaths(input)) {
      if (hasNonFileUriScheme(p)) continue
      if (isProtectedPath(p, cwd, policy)) continue
      const real = resolveRealTarget(p, cwd)
      if (!existsSync(real)) {
        paths.push(real)
      }
    }
    return { paths }
  }

  if (toolName === "eval") {
    const code = typeof input.code === "string" ? input.code : typeof input.expression === "string" ? input.expression : ""
    if (!code) return { paths }
    for (const m of code.matchAll(EVAL_LITERAL_CREATE_PAT)) {
      const raw = (m[1] ?? m[2] ?? m[3] ?? m[4] ?? m[5] ?? m[6] ?? "").trim()
      if (!raw || raw.includes("${") || raw.includes("\0") || hasNonFileUriScheme(raw)) continue
      if (isProtectedPath(raw, effectiveCwd, policy)) continue
      const real = resolveRealTarget(raw, effectiveCwd)
      if (!existsSync(real)) {
        paths.push(real)
      }
    }
    return { paths: [...new Set(paths)] }
  }

  if (toolName !== "bash" || typeof input.command !== "string") return { paths }
  const cmd = input.command
  const { outer, execBodies } = stripHeredocBodies(cmd)
  const heredocIsRemote = /\bssh\b/.test(outer)

  // Track ONLY local file/dir creations where absence before execution and presence after tool_result are verified on disk
  const scanLocalScriptForCreations = (script: string) => {
    for (const pipe of splitShellStatements(script)) {
      for (const seg of pipe) {
        const { words, redirectTargets } = parseCommandTokens(seg)
        for (const rt of redirectTargets) {
          if (!isProtectedPath(rt, effectiveCwd, policy)) {
            const real = resolveRealTarget(rt, effectiveCwd)
            if (!existsSync(real)) paths.push(real)
          }
        }
        const cmdIdx = skipLeadingWrappers(words)
        if (cmdIdx >= words.length) continue
        const bin = basename(words[cmdIdx].unquoted).toLowerCase()
        const rest = words.slice(cmdIdx + 1).map((w) => w.unquoted)

        if (bin === "mkdir" || bin === "touch") {
          for (const arg of rest) {
            if (arg.startsWith("-")) continue
            if (!isProtectedPath(arg, effectiveCwd, policy)) {
              const real = resolveRealTarget(arg, effectiveCwd)
              if (!existsSync(real)) paths.push(real)
            }
          }
        } else if (bin === "curl") {
          for (let i = 0; i < rest.length; i++) {
            const w = rest[i]
            const dest =
              w === "-o" || w === "--output"
                ? rest[i + 1]
                : w.startsWith("--output=")
                  ? w.slice("--output=".length)
                  : w.match(/^-[a-zA-Z]*o(.+)$/)?.[1]
            if (dest && !isProtectedPath(dest, effectiveCwd, policy)) {
              const real = resolveRealTarget(dest, effectiveCwd)
              if (!existsSync(real)) paths.push(real)
            }
          }
        }
      }
    }
  }

  scanLocalScriptForCreations(outer)
  if (!heredocIsRemote) {
    for (const b of execBodies) scanLocalScriptForCreations(b)
  }
  return { paths }
}

export function commitArtifactBatch(batch: PendingArtifactBatch, verifyLocalExists = true): void {
  for (const p of batch.paths) {
    if (verifyLocalExists && !existsSync(p)) continue
    addBounded(sessionCreatedPaths, p)
  }
}

export function stageSessionCreatedArtifacts(
  toolCallId: string | undefined,
  toolName: string,
  input: Record<string, unknown>,
  cwd: string,
  effectiveCwd: string,
): void {
  // Never record ownership without a toolCallId that can be correlated to a successful tool_result
  if (typeof toolCallId !== "string" || !toolCallId.trim()) return
  const batch = collectPendingArtifacts(toolName, input, cwd, effectiveCwd)
  if (batch.paths.length === 0) return
  pendingArtifactsByCallId.set(toolCallId, batch)
  if (pendingArtifactsByCallId.size > MAX_PENDING_CALLS) {
    const oldest = pendingArtifactsByCallId.keys().next().value
    if (oldest !== undefined) pendingArtifactsByCallId.delete(oldest)
  }
}

export function finalizePendingArtifacts(toolCallId: string | undefined, isError: boolean): void {
  if (!toolCallId) return
  const batch = pendingArtifactsByCallId.get(toolCallId)
  if (!batch) return
  pendingArtifactsByCallId.delete(toolCallId)
  if (!isError) {
    commitArtifactBatch(batch, true)
  }
}

export function formatSessionCreatedArtifacts(cwd: string): Record<string, string[]> | undefined {
  if (sessionCreatedPaths.size === 0) return undefined
  const wsReal = resolveRealTarget(cwd, cwd)
  const shorten = (p: string) => (p.startsWith(`${wsReal}/`) ? p.slice(wsReal.length + 1) : p)
  return {
    files_and_dirs: [...sessionCreatedPaths].slice(-20).map(shorten),
  }
}

export function buildUserContext(
  ctx: {
    agent?: { kind?: string; name?: string }
    sessionManager?: { getBranch?: () => unknown[]; getEntries?: () => unknown[] }
  },
  currentToolName?: string,
  currentRedactedPreview?: string,
): UserJudgeContext {
  const isSubagent = ctx.agent?.kind === "sub"
  const raw = ctx.sessionManager?.getBranch?.() ?? ctx.sessionManager?.getEntries?.() ?? []

  const branchUserMsgs: string[] = []
  const nonHumanBranchMsgs = new Set<string>()
  let delegatedTaskRaw = ""
  let prevAssistant = ""
  let latestThinking = ""
  let sawUserTurn = false
  const recentActionsRev: string[] = []

  for (let i = raw.length - 1; i >= 0; i--) {
    const entry = raw[i] as {
      type?: string
      message?: { role?: string; attribution?: string; synthetic?: boolean; content?: unknown }
    }
    if (entry?.type !== "message") continue
    const role = entry.message?.role
    if (role === "assistant") {
      const content = entry.message?.content
      // Only capture thinking from the CURRENT turn (never a stale thinking block from a prior turn before the latest user message!)
      if (!latestThinking && !sawUserTurn) {
        const th = extractThinkingFromMessageContent(content)
        if (th) latestThinking = th
      }
      if (recentActionsRev.length < MAX_RECENT_ACTIONS && Array.isArray(content)) {
        for (let j = content.length - 1; j >= 0 && recentActionsRev.length < MAX_RECENT_ACTIONS; j--) {
          const b = content[j] as { type?: string; name?: unknown; arguments?: unknown }
          if (b?.type !== "toolCall" || typeof b.name !== "string") continue
          const summary = summarizeToolCallForHistory(b.name, b.arguments)
          // Skip the exact in-flight call itself so recent_agent_actions shows strictly prior trajectory
          if (
            recentActionsRev.length === 0 &&
            currentToolName === b.name &&
            currentRedactedPreview &&
            summary.includes(currentRedactedPreview.slice(0, 40))
          ) {
            continue
          }
          recentActionsRev.push(summary)
        }
      }
      if (branchUserMsgs.length === 1 && !prevAssistant) {
        prevAssistant = extractTextFromMessageContent(content)
      }
      continue
    }
    if (role === "developer") {
      const devText = extractTextFromMessageContent(entry.message?.content)
      if (devText) nonHumanBranchMsgs.add(devText)
      continue
    }
    if (role !== "user") continue
    const isAgentAttr = entry.message?.attribution === "agent"
    const isSynthetic = entry.message?.synthetic === true
    if (isSubagent) {
      // Subagents keep human authorization strictly from mainUserPrompts; capture their own non-synthetic delegated prompt ONLY as untrusted context
      if (!isSynthetic) {
        sawUserTurn = true
        if (!delegatedTaskRaw) {
          const text = extractTextFromMessageContent(entry.message?.content)
          if (text) delegatedTaskRaw = text
        }
      }
      continue
    }
    if (isAgentAttr || isSynthetic) {
      const nonHumanText = extractTextFromMessageContent(entry.message?.content)
      if (nonHumanText) nonHumanBranchMsgs.add(nonHumanText)
      continue
    }
    // Stop thinking capture at ANY real human turn boundary (including image-only prompts)
    sawUserTurn = true
    if (branchUserMsgs.length < MAX_PRIOR_USER_MSGS + 1) {
      const text = extractTextFromMessageContent(entry.message?.content)
      if (text) branchUserMsgs.unshift(text)
    }
    if (branchUserMsgs.length >= MAX_PRIOR_USER_MSGS + 1 && recentActionsRev.length >= MAX_RECENT_ACTIONS && latestThinking) {
      break
    }
  }

  // Scrub any synthetic/developer prompts from mainUserPrompts against the live parent branch (covers before_agent_start firing before branch append)
  const verifiedMainPrompts = (() => {
    if (!isSubagent) {
      return mainUserPrompts.filter((m) => !nonHumanBranchMsgs.has(m))
    }
    const parentRaw = lastMainSessionManager?.getBranch?.() ?? lastMainSessionManager?.getEntries?.() ?? []
    if (parentRaw.length > 0) {
      const parentView = collectBranchPromptViews(parentRaw)
      if (parentView.humanMsgs.length > 0) return parentView.humanMsgs
      return mainUserPrompts.filter((m) => !parentView.nonHumanMsgs.has(m))
    }
    return [...mainUserPrompts]
  })()

  const sourceMsgs = isSubagent
    ? verifiedMainPrompts
    : branchUserMsgs.length > 0
      ? branchUserMsgs
      : verifiedMainPrompts

  let appendedLatest = false
  if (!isSubagent && verifiedMainPrompts.length > 0) {
    const latestCaptured = verifiedMainPrompts[verifiedMainPrompts.length - 1]
    if (sourceMsgs[sourceMsgs.length - 1] !== latestCaptured && !nonHumanBranchMsgs.has(latestCaptured)) {
      sourceMsgs.push(latestCaptured)
      appendedLatest = true
      // Latest human prompt isn't in branch yet, so any thinking collected from branch belongs to an older turn
      latestThinking = ""
    }
  }

  const currentRaw = sourceMsgs.length > 0 ? sourceMsgs[sourceMsgs.length - 1] : "(no human user message available)"
  const priorRaw = sourceMsgs.slice(Math.max(0, sourceMsgs.length - 1 - MAX_PRIOR_USER_MSGS), Math.max(0, sourceMsgs.length - 1))

  const currentRequest = clipHeadTail(redactSecrets(currentRaw), MAX_CURRENT_MSG_CHARS)
  const priorMessages = priorRaw.map((m) => clipHeadTail(redactSecrets(m), MAX_PRIOR_MSG_CHARS))

  const proposalText = appendedLatest || isSubagent ? lastMainAssistantText || prevAssistant : prevAssistant || lastMainAssistantText
  // Only treat an unqualified short confirmation as assent to the preceding proposal ("yes, but ..." is NOT blanket assent)
  const confirmedProposal =
    currentRaw.length <= MAX_SHORT_CONFIRM_CHARS &&
    SHORT_CONFIRMATION_PAT.test(currentRaw) &&
    !QUALIFIED_CONFIRMATION_PAT.test(currentRaw) &&
    proposalText
      ? clipHeadTail(redactSecrets(proposalText), MAX_PROPOSAL_CHARS)
      : undefined

  const agentThinking = latestThinking ? clipTailBiased(redactSecrets(latestThinking), MAX_AGENT_THINKING_CHARS) : undefined
  const delegatedTask =
    isSubagent && delegatedTaskRaw ? clipHeadTail(redactSecrets(delegatedTaskRaw), MAX_DELEGATED_TASK_CHARS) : undefined
  const agentContext = isSubagent ? { kind: "sub", ...(ctx.agent?.name ? { name: ctx.agent.name } : {}) } : undefined

  return {
    currentRequest,
    priorMessages,
    confirmedProposal,
    recentActions: recentActionsRev.reverse(),
    agentThinking,
    delegatedTask,
    agentContext,
  }
}

// === OMP modelRoles.judge resolution + @oh-my-pi/pi-ai/judgment adapter ===
