// 0 ms deterministic plain-English confirmation summary, serialized confirm queue, and interactive 5-option / binary pickers.
import { basename } from "node:path"
import { listRemoteInvocations } from "./readonly.ts"
import {
  extractSshAndShSubcommands,
  parseCommandTokens,
  skipLeadingWrappers,
  splitShellStatements,
  stripHeredocBodies,
  stringifyToolInput,
  summarizeEditPayload,
} from "./shell.ts"
import { extractTargetPaths, hasNonFileUriScheme } from "./paths.ts"
import { EVAL_DIRECT_RISK_RULES, EVAL_MUTATES_PAT } from "./profiles.ts"
import { checkSegmentProtectedMutation } from "./protected.ts"
import { clipHeadTail, clipTailBiased, redactSecrets } from "./redact.ts"
import { matchAllBashRules } from "./rules.ts"
import {
  getStaleExtensionNotice,
  type GrantCandidate,
  type InteractiveDecision,
  type ResolvedPolicy,
  type RiskAssessment,
} from "./types.ts"

let confirmQueue: Promise<unknown> = Promise.resolve()

export function serializedConfirm<T>(fn: () => Promise<T>): Promise<T> {
  const next = confirmQueue.then(fn, fn)
  confirmQueue = next.then(
    () => undefined,
    () => undefined,
  )
  return next
}

export function buildPlainEnglishSummary(
  toolName: string,
  input: Record<string, unknown>,
  check: RiskAssessment,
  effectiveCwd: string,
  agentThinking?: string,
): string {
  const bullets: string[] = []

  if (toolName === "bash" && typeof input.command === "string") {
    const cmd = input.command
    const remotes = listRemoteInvocations(cmd)
    if (remotes.length > 0) {
      const hosts = [...new Set(remotes.map((r) => `${r.bin.toUpperCase()} ${r.dest ?? "remote"}${r.port ? `:${r.port}` : ""}`))]
      bullets.push(`Runs remotely: ${hosts.join(", ")}`)
    }

    const { outer, execBodies } = stripHeredocBodies(cmd)
    const { sshRemote, shDashC } = extractSshAndShSubcommands(outer)
    const allScripts = [outer, ...sshRemote, ...shDashC, ...execBodies]
    const createdTemps = new Set<string>()
    const flaggedLines: string[] = []
    const seenFlagged = new Set<string>()

    for (const src of allScripts) {
      for (const pipe of splitShellStatements(src)) {
        for (const seg of pipe) {
          const { words, redirectTargets } = parseCommandTokens(seg)
          for (const rt of redirectTargets) {
            if (/^\/(?:tmp|dev\/shm)\//.test(rt)) createdTemps.add(rt)
          }
          const cmdIdx = skipLeadingWrappers(words)
          if (cmdIdx < words.length) {
            const bin = basename(words[cmdIdx].unquoted).toLowerCase()
            const rest = words.slice(cmdIdx + 1).map((w) => w.unquoted)
            if (bin === "curl") {
              for (let i = 0; i < rest.length; i++) {
                const w = rest[i]
                const dest =
                  w === "-o" || w === "--output"
                    ? rest[i + 1]
                    : w.startsWith("--output=")
                      ? w.slice("--output=".length)
                      : w.match(/^-[a-zA-Z]*o(.+)$/)?.[1]
                if (dest && /^\/(?:tmp|dev\/shm)\//.test(dest)) createdTemps.add(dest)
              }
            }
          }
          // Skip outer `ssh` wrapper segment when we also inspect its unwrapped remote segments (avoids duplicate `Deletes: ssh ...`)
          const segBin = cmdIdx < words.length ? basename(words[cmdIdx].unquoted).toLowerCase() : ""
          if (src === outer && segBin === "ssh" && sshRemote.length > 0) continue

          // Capture exact risky segment(s) so they are NEVER hidden behind `[...]`
          const segHits = matchAllBashRules(seg).filter((h) => h.rule.label !== "remote SSH/SCP/SFTP")
          const segProt = checkSegmentProtectedMutation(seg, new Map(), effectiveCwd, false, false, "")
          if (segHits.length > 0 || segProt) {
            const cleaned = redactSecrets(seg).replace(/\s+/g, " ").trim()
            const tag = segProt
              ? `Protected write (${segProt.target})`
              : segHits[0].rule.label.startsWith("file deletion") || segHits[0].rule.label === "file unlink"
                ? "Deletes"
                : segHits[0].rule.label.includes("docker")
                  ? "Docker"
                  : segHits[0].rule.label.includes("process kill")
                    ? "Kills process"
                    : segHits[0].rule.label.includes("git")
                      ? "Git change"
                      : segHits[0].rule.label.includes("SQL")
                        ? "Database"
                        : "Flagged"
            const line = `${tag}: ${clipHeadTail(cleaned, 140)}`
            if (!seenFlagged.has(line) && flaggedLines.length < 4) {
              seenFlagged.add(line)
              flaggedLines.push(line)
            }
          }
        }
      }
    }

    if (createdTemps.size > 0) {
      bullets.push(`Temp file created in command: ${[...createdTemps].slice(0, 3).join(", ")}`)
    }
    for (const fl of flaggedLines) {
      bullets.push(fl)
    }
  } else if (toolName === "write" || toolName === "edit" || toolName === "ast_edit") {
    const paths = extractTargetPaths(input)
    if (paths.length > 0) {
      bullets.push(`Target file(s): ${paths.slice(0, 3).join(", ")}`)
    }
    if (toolName === "write" && typeof input.content === "string" && paths.some((p) => hasNonFileUriScheme(p))) {
      const compact = redactSecrets(input.content).replace(/\s+/g, " ").trim()
      bullets.push(`Payload: ${compact ? clipHeadTail(compact, 120) : "(empty)"}`)
    } else if (toolName === "edit" || toolName === "ast_edit" || paths.length === 0) {
      const summary = summarizeEditPayload(toolName, input, paths)
      if (summary) {
        bullets.push(`${paths.length === 0 ? "Unrecognized input" : "Edit summary"}: ${clipHeadTail(summary, 180)}`)
      }
    }
  } else if (toolName === "github" || toolName === "gitlab") {
    const op = typeof input.op === "string" ? input.op.trim() : "unknown"
    const repo = typeof input.repo === "string" && input.repo.trim() ? ` repo=${redactSecrets(input.repo.trim())}` : ""
    const flags = [input.force === true ? "force" : "", input.forceWithLease === true ? "forceWithLease" : ""].filter(Boolean).join(",")
    bullets.push(`Operation: ${toolName} ${op}${flags ? ` (${flags})` : ""}${repo}`)
  } else if (toolName === "manage_skill") {
    const action = typeof input.action === "string" ? input.action.trim() : "unknown"
    const name = typeof input.name === "string" ? input.name.trim() : "(unnamed)"
    bullets.push(`Managed skill: ${action} "${redactSecrets(name)}"`)
  } else if (toolName === "eval") {
    const code = stringifyToolInput(toolName, input, effectiveCwd)
    const lines = code.split(/\r?\n/).filter((l) => EVAL_DIRECT_RISK_RULES.some((r) => r.pattern.test(l)) || EVAL_MUTATES_PAT.test(l))
    if (lines.length > 0) {
      bullets.push(`Flagged line: ${clipHeadTail(redactSecrets(lines[0].trim()), 140)}`)
    }
  }

  if (agentThinking) {
    const oneLineThought = agentThinking.replace(/\s+/g, " ").trim()
    bullets.push(`Agent's stated intent (untrusted): "${clipTailBiased(oneLineThought, 160)}"`)
  }

  return bullets.length > 0 ? bullets.map((b) => `• ${b}`).join("\n") : ""
}

export async function promptInteractiveApproval(
  ctx: { ui?: { confirm?: Function; select?: Function } },
  toolName: string,
  input: Record<string, unknown>,
  check: RiskAssessment,
  grantTargets: GrantCandidate[],
  reasonSummary: string,
  effectiveCwd: string,
  userRequest: string,
  preview: string,
  truncNote: string,
  policy: ResolvedPolicy,
  agentThinking?: string,
): Promise<InteractiveDecision> {
  const plainSummary = buildPlainEnglishSummary(toolName, input, check, effectiveCwd, agentThinking)
  const summaryBlock = plainSummary ? `\nWhat it does:\n${plainSummary}\n` : "\n"
  const staleNotice = getStaleExtensionNotice()
  const staleLine = staleNotice ? `\nExtension notice: ${staleNotice}` : ""

  // Protected paths, truncated payloads, or multi-rule compound commands ALWAYS use strict binary confirm
  if (grantTargets.length === 0 || check.protected || policy.forceManualAllRisky || typeof ctx.ui?.select !== "function") {
    const whyBinary = redactSecrets(
      check.binaryReason ??
        (policy.forceManualAllRisky
          ? "invalid config file — fail-closed one-time review"
          : check.protected
            ? "protected path or catastrophic operation — never auto-granted"
            : typeof ctx.ui?.select !== "function"
              ? "select UI unavailable"
              : "no grantable scope"),
    )
    const safeLabel = redactSecrets(check.label ?? toolName)
    const safeReason = redactSecrets(reasonSummary)
    const sourcePrefix = check.forceAsk ? "Policy" : "Judge"
    try {
      const ok = await ctx.ui?.confirm?.(
        `Confirm ${toolName}: ${safeLabel}?`,
        `${sourcePrefix}: ${safeReason}\nGrant scope: one-time only (${whyBinary})${summaryBlock}CWD: ${effectiveCwd}\nYour request: ${clipHeadTail(userRequest, 140)}${truncNote}${staleLine}\n\n${preview}`,
      )
      return ok ? { approved: true } : { approved: false }
    } catch {
      return { approved: false }
    }
  }

  const scopeLabel =
    grantTargets.length === 1
      ? grantTargets[0].label
      : grantTargets.map((g) => g.label.replace(/\s+in\s+[^+]+$/, "")).join(" + ")
  const optOnce = "Allow once"
  const optTurn = `Allow for this turn (${scopeLabel})`
  const optTimed = `Allow for 15 min (${scopeLabel})`
  const optAlways = `Always allow (${scopeLabel})`
  const optDeny = "Deny"
  const options = policy.profile.allowAlwaysGrants
    ? [optOnce, optTurn, optTimed, optAlways, optDeny]
    : [optOnce, optTurn, optTimed, optDeny]

  const title =
    `Confirm ${toolName}: ${redactSecrets(check.label ?? toolName)} (${redactSecrets(reasonSummary)})` +
    (plainSummary ? `\n${plainSummary}` : "") +
    `\n${clipHeadTail(preview, 320)}`
  const helpText =
    `Profile: ${policy.profileName} · CWD: ${effectiveCwd} · Request: ${clipHeadTail(userRequest, 100)}` +
    (staleNotice ? ` · Update: ${staleNotice}` : "")

  try {
    const choice = await ctx.ui.select(title, options, {
      initialIndex: 0,
      helpText,
    })
    if (choice === optOnce) return { approved: true }
    if (choice === optTurn) return { approved: true, grantDuration: "turn" }
    if (choice === optTimed) return { approved: true, grantDuration: "timed" }
    if (choice === optAlways && policy.profile.allowAlwaysGrants) return { approved: true, grantDuration: "always" }
    return { approved: false }
  } catch {
    return { approved: false }
  }
}
