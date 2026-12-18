// OMP Safety Judge extension entrypoint.
// Commands: /safety-judge enforce|shadow|off|status|profile [name]|test <cmd>|apply <file>|recent [n]|grants|revoke [all]
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent"
import { createHash } from "node:crypto"
import { existsSync, readFileSync } from "node:fs"
import { appendAuditLog, formatRecentAuditLines } from "./audit.ts"
import {
  clearPolicyCache,
  extractLiveAdditionalDirs,
  formatPolicyDiff,
  getActivePolicy,
  getAdditionalWorkspaceRoots,
  saveUserConfigAtomic,
  setSessionProfileOverride,
  validateAndCompileUserConfig,
} from "./config.ts"
import {
  addApprovalGrant,
  clearMemoryGrants,
  clearTurnGrants,
  findActiveGrant,
  formatGrantsSummary,
  getActiveGrantCount,
  loadPersistentGrants,
  revokePersistentGrantKeys,
  syncGrantPolicyGeneration,
} from "./grants.ts"
import { callConfiguredJudge, describeActiveJudgeRoute } from "./judge.ts"
import {
  buildUserContext,
  finalizePendingArtifacts,
  recordMainTurnStart,
  resetOwnershipState,
  stageSessionCreatedArtifacts,
} from "./ownership.ts"
import { stringifyToolInput } from "./shell.ts"
import { getLinkedWorktreeRoots, resolveLexical, resolveRealTarget } from "./paths.ts"
import { PROFILE_RANK } from "./profiles.ts"
import { buildContextualPreview, clipHeadTail, redactSecrets } from "./redact.ts"
import { assessToolCall } from "./rules.ts"
import {
  CONFIG_PATH,
  EXTENSION_VERSION,
  GRANTS_PATH,
  getStaleExtensionNotice,
  type ApprovalGrant,
  type GrantCandidate,
  type JudgeMode,
  type JudgeResult,
} from "./types.ts"
import { promptInteractiveApproval, serializedConfirm } from "./ui.ts"

let mode: JudgeMode = "enforce"
const stats = {
  fastAllow: 0,
  grantAllow: 0,
  judgeAllow: 0,
  userApproved: 0,
  userDenied: 0,
  shadowWouldAsk: 0,
  headlessBlocked: 0,
  errors: 0,
}

export default function safetyJudge(pi: ExtensionAPI): void {
  pi.on("before_agent_start", async (event, ctx) => {
    if (ctx.agent?.kind !== "main") return
    clearTurnGrants()
    const ev = event as { prompt?: unknown; synthetic?: boolean; attribution?: string }
    const prompt = typeof ev.prompt === "string" ? ev.prompt : ""
    const raw = ctx.sessionManager?.getBranch?.() ?? []
    recordMainTurnStart(prompt, raw, {
      synthetic: ev.synthetic,
      attribution: ev.attribution,
      sessionManager: ctx.sessionManager as never,
    })
  })

  pi.on("tool_result", (event) => {
    const ev = event as { toolCallId?: string; isError?: boolean }
    finalizePendingArtifacts(ev.toolCallId, Boolean(ev.isError))
  })

  const resetSessionState = () => {
    mode = "enforce"
    setSessionProfileOverride(null)
    clearMemoryGrants()
    resetOwnershipState()
  }
  pi.on("session_start", resetSessionState)
  pi.on("session_switch", resetSessionState)
  pi.on("session_clear", resetSessionState)

  pi.registerCommand("safety-judge", {
    description:
      "Control or inspect safety judge (enforce | shadow | off | status | profile [relaxed|balanced|strict] | test <cmd> | apply <file> | recent [n] | grants | revoke [all])",
    async handler(args, ctx) {
      const rawArgs = (args ?? "").trim()
      const parts = rawArgs.split(/\s+/).filter(Boolean)
      const sub = (parts[0] ?? "status").toLowerCase()

      if (sub === "off") {
        if (!ctx.hasUI || typeof ctx.ui?.confirm !== "function") {
          ctx.ui?.notify?.("Cannot disable safety judge without interactive confirmation.", "error")
          return
        }
        const ok = await ctx.ui.confirm(
          "Disable model judge for this session?",
          "Non-protected commands will skip the judge until re-enabled or OMP restarts. Protected paths, self-protection, and disk-wipe rules remain enforced.",
        )
        if (!ok) return
        mode = "off"
        appendAuditLog({ event: "mode_change", mode: "off", cwd: ctx.cwd })
        ctx.ui.notify("Safety judge set to OFF for this session (protected floor & Layer 1 denies remain active).", "warning")
        return
      }
      if (sub === "shadow") {
        mode = "shadow"
        appendAuditLog({ event: "mode_change", mode: "shadow", cwd: ctx.cwd })
        ctx.ui.notify("Safety judge set to SHADOW mode (logs & toasts would-ask; protected floor still enforced).", "info")
        return
      }
      if (sub === "on" || sub === "enforce") {
        mode = "enforce"
        appendAuditLog({ event: "mode_change", mode: "enforce", cwd: ctx.cwd })
        ctx.ui.notify("Safety judge set to ENFORCE mode.", "info")
        return
      }
      if (sub === "profile") {
        const target = parts[1]?.toLowerCase()
        const curPolicy = getActivePolicy()
        if (!target) {
          ctx.ui.notify(
            `Active profile: ${curPolicy.profileName} (gen=${curPolicy.policyGeneration}, minPAllow=${Math.round(curPolicy.minAllowProbability * 100)}%, alwaysGrants=${curPolicy.profile.allowAlwaysGrants}, config=${existsSync(CONFIG_PATH) ? CONFIG_PATH : "defaults"})` +
              (curPolicy.configError ? `\nConfig error: ${curPolicy.configError}` : ""),
            curPolicy.configError ? "warning" : "info",
          )
          return
        }
        if (target !== "relaxed" && target !== "balanced" && target !== "strict") {
          ctx.ui.notify("Unknown profile. Use: /safety-judge profile [relaxed | balanced | strict]", "error")
          return
        }
        if (PROFILE_RANK[target] < PROFILE_RANK[curPolicy.profileName]) {
          if (!ctx.hasUI || typeof ctx.ui?.confirm !== "function") {
            ctx.ui?.notify?.("Loosening security profile requires interactive confirmation.", "error")
            return
          }
          const ok = await ctx.ui.confirm(
            `Switch session profile from ${curPolicy.profileName} to ${target}?`,
            "This loosens non-protected checks for the current session (protected floor stays locked).",
          )
          if (!ok) return
        }
        setSessionProfileOverride(target)
        const nextPolicy = getActivePolicy()
        syncGrantPolicyGeneration(nextPolicy)
        appendAuditLog({ event: "profile_change", from: curPolicy.profileName, to: target, cwd: ctx.cwd })
        ctx.ui.notify(
          `Session profile set to ${target.toUpperCase()} (minPAllow=${Math.round(nextPolicy.minAllowProbability * 100)}%, alwaysGrants=${nextPolicy.profile.allowAlwaysGrants}).`,
          "info",
        )
        return
      }
      if (sub === "test") {
        const cmdToTest = rawArgs.replace(/^test\s*/i, "").trim()
        if (!cmdToTest) {
          ctx.ui.notify("Usage: /safety-judge test <bash command>", "info")
          return
        }
        const curPolicy = getActivePolicy()
        const check = assessToolCall("bash", { command: cmdToTest }, ctx.cwd, ctx.cwd, curPolicy)
        const outcome = !check.risky
          ? "FAST-ALLOW (no model call)"
          : check.protected || check.forceAsk || curPolicy.forceManualAllRisky
            ? "HARD-LOCK (binary confirm, never auto-granted)"
            : `ELIGIBLE FOR JUDGE (profile=${curPolicy.profileName}, minPAllow=${Math.round(curPolicy.minAllowProbability * 100)}%)`
        const detail = check.risky
          ? `\nRule: ${check.ruleId ?? "-"} (${check.label ?? "-"}) | headlessBlock=${Boolean(check.blockHeadless)}` +
            (check.grantCandidate ? ` | grantScope=${check.grantCandidate.scopeId}` : check.binaryReason ? ` | binary=${check.binaryReason}` : "")
          : ""
        ctx.ui.notify(`[dry-run] ${outcome}${detail}`, "info")
        return
      }
      if (sub === "apply") {
        const candidateArg = rawArgs.replace(/^apply\s*/i, "").trim()
        if (!candidateArg) {
          ctx.ui.notify(`Usage: /safety-judge apply <path-to-candidate.json> (installs to ${CONFIG_PATH})`, "info")
          return
        }
        if (!ctx.hasUI || typeof ctx.ui?.confirm !== "function") {
          ctx.ui?.notify?.("Applying safety-judge config requires interactive confirmation.", "error")
          return
        }
        const candidatePath = resolveLexical(candidateArg, ctx.cwd)
        let rawText: string
        try {
          rawText = readFileSync(candidatePath, "utf8")
        } catch (err) {
          ctx.ui.notify(`Cannot read ${candidatePath}: ${err instanceof Error ? err.message : String(err)}`, "error")
          return
        }
        let parsed: unknown
        try {
          parsed = JSON.parse(rawText)
        } catch (err) {
          ctx.ui.notify(`Invalid JSON in ${candidatePath}: ${err instanceof Error ? err.message : String(err)}`, "error")
          return
        }
        const validated = validateAndCompileUserConfig(parsed)
        if (!validated.policy) {
          ctx.ui.notify(`Config validation failed:\n• ${validated.errors.join("\n• ")}`, "error")
          return
        }
        const curPolicy = getActivePolicy()
        const diff = formatPolicyDiff(curPolicy, validated.policy)
        const digest = createHash("sha256").update(rawText).digest("hex").slice(0, 12)
        const ok = await ctx.ui.confirm(
          `Apply safety-judge config to ${CONFIG_PATH}?`,
          `Candidate: ${candidatePath} (sha256=${digest})\n\nEffective policy changes:\n${diff}`,
        )
        if (!ok) {
          ctx.ui.notify("Cancelled — existing safety-judge config unchanged.", "info")
          return
        }
        try {
          const freshText = readFileSync(candidatePath, "utf8")
          const freshDigest = createHash("sha256").update(freshText).digest("hex").slice(0, 12)
          if (freshDigest !== digest) {
            ctx.ui.notify("Aborted: candidate file changed while confirmation dialog was open.", "error")
            return
          }
          clearPolicyCache()
          const freshCur = getActivePolicy()
          if (freshCur.policyGeneration !== curPolicy.policyGeneration) {
            ctx.ui.notify("Aborted: installed safety-judge.json changed while confirmation dialog was open.", "error")
            return
          }
        } catch {
          ctx.ui.notify("Aborted: candidate file is no longer readable.", "error")
          return
        }
        if (!saveUserConfigAtomic(validated.policy.rawUserConfig!)) {
          ctx.ui.notify(`Failed to save ${CONFIG_PATH}.`, "error")
          return
        }
        setSessionProfileOverride(null)
        const applied = getActivePolicy()
        syncGrantPolicyGeneration(applied)
        appendAuditLog({ event: "config_applied", profile: applied.profileName, gen: applied.policyGeneration, digest, cwd: ctx.cwd })
        ctx.ui.notify(`Applied ${CONFIG_PATH} (profile=${applied.profileName}, gen=${applied.policyGeneration}).`, "info")
        return
      }
      if (sub === "recent") {
        const requested = Number.parseInt(parts[1] ?? "8", 10)
        const limit = Number.isFinite(requested) ? Math.min(25, Math.max(1, requested)) : 8
        ctx.ui.notify(formatRecentAuditLines(limit), "info")
        return
      }
      if (sub === "grants") {
        ctx.ui.notify(formatGrantsSummary(ctx.cwd), "info")
        return
      }
      if (sub === "revoke") {
        const revokeAll = (parts[1] ?? "").toLowerCase() === "all"
        const clearedMem = clearMemoryGrants()
        const persistent = loadPersistentGrants()
        const wsRoots = new Set(getLinkedWorktreeRoots(ctx.cwd).map((r) => resolveRealTarget(r, ctx.cwd)))
        const targetKeys = [...persistent.values()]
          .filter((g) => revokeAll || wsRoots.has(g.workspace))
          .map((g) => g.key)

        let clearedPersist = 0
        let persistFailed = false
        if (targetKeys.length > 0 && ctx.hasUI && typeof ctx.ui?.confirm === "function") {
          const ok = await ctx.ui.confirm(
            `Revoke ${targetKeys.length} persistent safety-judge grant${targetKeys.length === 1 ? "" : "s"}?`,
            revokeAll
              ? "Removes all saved 'Always allow' grants across all workspaces."
              : `Removes saved 'Always allow' grants for ${ctx.cwd}.`,
          )
          if (ok) {
            const res = revokePersistentGrantKeys(targetKeys)
            clearedPersist = res.clearedPersist
            persistFailed = res.persistFailed
          }
        }
        appendAuditLog({ event: "grants_revoked", clearedMem, clearedPersist, persistFailed, revokeAll, cwd: ctx.cwd })
        if (persistFailed) {
          ctx.ui.notify(
            `Revoked ${clearedMem} session/timed grant(s) and blocked ${targetKeys.length} persistent grant(s) in this session, but failed to update ${GRANTS_PATH}.`,
            "error",
          )
        } else {
          ctx.ui.notify(
            `Revoked ${clearedMem} session/timed grant${clearedMem === 1 ? "" : "s"} and ${clearedPersist} persistent grant${clearedPersist === 1 ? "" : "s"}.`,
            "info",
          )
        }
        return
      }

      const policy = getActivePolicy()
      const activeGrantCount = getActiveGrantCount(policy)
      const staleNotice = getStaleExtensionNotice()
      ctx.ui.notify(
        `Safety judge v${EXTENSION_VERSION}: ${mode.toUpperCase()} | profile=${policy.profileName} | judge=${describeActiveJudgeRoute(policy)} | minPAllow=${Math.round(policy.minAllowProbability * 100)}% | ` +
          `fastAllow=${stats.fastAllow} grantAllow=${stats.grantAllow} judgeAllow=${stats.judgeAllow} approved=${stats.userApproved} denied=${stats.userDenied} shadowAsk=${stats.shadowWouldAsk} headlessBlock=${stats.headlessBlocked} errors=${stats.errors} | grants=${activeGrantCount}` +
          (staleNotice ? ` | STALE: ${staleNotice}` : "") +
          (policy.configError ? ` | CONFIG_ERROR: ${policy.configError}` : ""),
        policy.configError || staleNotice ? "warning" : "info",
      )
    },
  })

  pi.on("tool_call", async (event, ctx) => {
    try {
      const policy = getActivePolicy()
      const input = (event.input ?? {}) as Record<string, unknown>
      const toolCallId = (event as { toolCallId?: string }).toolCallId
      const effectiveCwd =
        event.toolName === "bash" && typeof input.cwd === "string" && input.cwd.trim()
          ? resolveLexical(input.cwd.trim(), ctx.cwd)
          : ctx.cwd

      const liveSessionDirs = extractLiveAdditionalDirs(ctx.sessionManager as never)
      const check = assessToolCall(event.toolName, input, ctx.cwd, effectiveCwd, policy, liveSessionDirs)
      if (!check.risky) {
        stageSessionCreatedArtifacts(toolCallId, event.toolName, input, ctx.cwd, effectiveCwd)
        stats.fastAllow++
        return
      }

      // `mode === "off"` skips the model judge on non-protected rules, while ALWAYS enforcing the protected floor
      if (mode === "off" && !check.protected) {
        stageSessionCreatedArtifacts(toolCallId, event.toolName, input, ctx.cwd, effectiveCwd)
        stats.fastAllow++
        return
      }

      const rawInputStr = stringifyToolInput(event.toolName, input, effectiveCwd)
      const redactedFull = redactSecrets(rawInputStr)
      const preview = buildContextualPreview(redactedFull, 480, check.matchOffset)
      const agentKind = ctx.agent?.kind ?? "unknown"
      const agentId = ctx.agent?.id

      const allRequiredGrants =
        !check.protected && !check.truncated && !policy.forceManualAllRisky
          ? check.requiredGrants ?? (check.grantCandidate ? [check.grantCandidate] : [])
          : []
      const missingGrants: GrantCandidate[] = []
      if (allRequiredGrants.length > 0) {
        const matchedGrants: ApprovalGrant[] = []
        for (const cand of allRequiredGrants) {
          const hit = findActiveGrant(cand, effectiveCwd, policy)
          if (hit) matchedGrants.push(hit)
          else missingGrants.push(cand)
        }
        if (missingGrants.length === 0) {
          stageSessionCreatedArtifacts(toolCallId, event.toolName, input, ctx.cwd, effectiveCwd)
          stats.grantAllow++
          appendAuditLog({
            mode,
            profile: policy.profileName,
            agentKind,
            agentId,
            cwd: effectiveCwd,
            tool: event.toolName,
            ruleId: check.ruleId,
            trigger: check.label,
            preview: clipHeadTail(redactedFull, 200),
            decision: "grant_allow",
            grantDuration: matchedGrants[0].duration,
            grantScope: matchedGrants.map((g) => g.scopeId).join(" + "),
            pAllow: 1,
            latencyMs: 0,
          })
          return
        }
      }

      const userCtx = buildUserContext(ctx as never, event.toolName, redactedFull)
      const isHeadless = !ctx.hasUI || typeof ctx.ui?.confirm !== "function"

      if (isHeadless && (check.blockHeadless || policy.forceManualAllRisky) && !(mode === "shadow" && !check.protected)) {
        stats.headlessBlocked++
        appendAuditLog({
          mode,
          profile: policy.profileName,
          agentKind,
          agentId,
          cwd: effectiveCwd,
          tool: event.toolName,
          ruleId: check.ruleId,
          trigger: check.label,
          preview: clipHeadTail(redactedFull, 200),
          decision: "headless_block_policy",
          pAllow: 0,
          latencyMs: 0,
        })
        return {
          block: true,
          reason: `Safety judge blocked high-impact ${event.toolName} (${check.label}) in headless/subagent context. Escalate to the user for approval.`,
        }
      }

      let judge: JudgeResult
      if (check.forceAsk || policy.forceManualAllRisky) {
        judge = {
          decision: "ask",
          pAllow: 0,
          latencyMs: 0,
          error: policy.forceManualAllRisky
            ? `invalid safety-judge.json (fail-closed manual review): ${policy.configError ?? "config error"}`
            : `protected/forced review: ${check.label}`,
        }
      } else {
        const linkedWorktrees = getLinkedWorktreeRoots(ctx.cwd)
        const extraWorkspaceRoots = getAdditionalWorkspaceRoots(ctx.cwd, policy, liveSessionDirs)
        judge = await callConfiguredJudge(
          ctx as never,
          effectiveCwd,
          linkedWorktrees,
          userCtx,
          event.toolName,
          redactedFull,
          policy,
          extraWorkspaceRoots,
        )
        if (judge.error && judge.pAllow === 0) stats.errors++
      }

      if (judge.decision === "allow") {
        stageSessionCreatedArtifacts(toolCallId, event.toolName, input, ctx.cwd, effectiveCwd)
        stats.judgeAllow++
        appendAuditLog({
          mode,
          profile: policy.profileName,
          agentKind,
          agentId,
          cwd: effectiveCwd,
          tool: event.toolName,
          ruleId: check.ruleId,
          trigger: check.label,
          preview: clipHeadTail(redactedFull, 200),
          decision: "allow",
          backend: judge.backend,
          judgeModel: judge.judgeModel,
          stage: judge.stage,
          pAllow: Number(judge.pAllow.toFixed(3)),
          latencyMs: judge.latencyMs,
        })
        return
      }

      if (mode === "shadow" && !check.protected) {
        stats.shadowWouldAsk++
        appendAuditLog({
          mode: "shadow",
          profile: policy.profileName,
          agentKind,
          agentId,
          cwd: effectiveCwd,
          tool: event.toolName,
          ruleId: check.ruleId,
          trigger: check.label,
          preview: clipHeadTail(redactedFull, 200),
          decision: "shadow_would_ask",
          backend: judge.backend,
          judgeModel: judge.judgeModel,
          stage: judge.stage,
          stage2Veto: judge.stage2Veto || undefined,
          pAllow: Number(judge.pAllow.toFixed(3)),
          reasonTag: judge.reasonTag,
          latencyMs: judge.latencyMs,
          error: judge.error,
        })
        if (ctx.hasUI) {
          ctx.ui.notify(
            `[safety-judge shadow] Would ask (${check.label}, P(allow)=${Math.round(judge.pAllow * 100)}%): ${clipHeadTail(redactedFull, 90)}`,
            "warning",
          )
        }
        return
      }

      const reasonSummary = judge.error
        ? judge.error
        : `P(allow)=${Math.round(judge.pAllow * 100)}%${judge.reasonTag ? ` · ${judge.reasonTag.replaceAll("_", " ")}` : ""}`

      if (isHeadless) {
        stats.headlessBlocked++
        appendAuditLog({
          mode,
          profile: policy.profileName,
          agentKind,
          agentId,
          cwd: effectiveCwd,
          tool: event.toolName,
          ruleId: check.ruleId,
          trigger: check.label,
          preview: clipHeadTail(redactedFull, 200),
          decision: "headless_block",
          backend: judge.backend,
          judgeModel: judge.judgeModel,
          stage: judge.stage,
          stage2Veto: judge.stage2Veto || undefined,
          pAllow: Number(judge.pAllow.toFixed(3)),
          reasonTag: judge.reasonTag,
          latencyMs: judge.latencyMs,
          error: judge.error,
        })
        return {
          block: true,
          reason: `Safety judge requires confirmation (${check.label}; ${reasonSummary}) but no interactive UI is available. Ask the user first.`,
        }
      }

      const truncNote = check.truncated ? `\n[TRUNCATED: ${rawInputStr.length} chars total — matched region shown]` : ""
      const decision = await serializedConfirm(() =>
        promptInteractiveApproval(
          ctx as never,
          event.toolName,
          input,
          check,
          missingGrants,
          reasonSummary,
          effectiveCwd,
          userCtx.currentRequest,
          preview,
          truncNote,
          policy,
          userCtx.agentThinking,
        ),
      )

      if (decision.approved) {
        stageSessionCreatedArtifacts(toolCallId, event.toolName, input, ctx.cwd, effectiveCwd)
        stats.userApproved++
        let grantPersistFailed = false
        if (decision.grantDuration && missingGrants.length > 0 && !check.protected && !policy.forceManualAllRisky) {
          for (const cand of missingGrants) {
            const added = addApprovalGrant(cand, decision.grantDuration, policy)
            if (!added.persisted) grantPersistFailed = true
          }
        }
        if (grantPersistFailed && ctx.hasUI) {
          ctx.ui.notify(
            `Approved this call, but failed to persist "Always allow" grant to ${GRANTS_PATH}.`,
            "warning",
          )
        }
        appendAuditLog({
          mode,
          profile: policy.profileName,
          agentKind,
          agentId,
          cwd: effectiveCwd,
          tool: event.toolName,
          ruleId: check.ruleId,
          trigger: check.label,
          preview: clipHeadTail(redactedFull, 200),
          decision: decision.grantDuration ? `ask_approved_${decision.grantDuration}` : "ask_approved",
          grantDuration: decision.grantDuration,
          grantScope: decision.grantDuration && missingGrants.length > 0 ? missingGrants.map((g) => g.scopeId).join(" + ") : undefined,
          backend: judge.backend,
          judgeModel: judge.judgeModel,
          stage: judge.stage,
          stage2Veto: judge.stage2Veto || undefined,
          pAllow: Number(judge.pAllow.toFixed(3)),
          reasonTag: judge.reasonTag,
          latencyMs: judge.latencyMs,
          error: judge.error,
        })
        return
      }

      stats.userDenied++
      appendAuditLog({
        mode,
        profile: policy.profileName,
        agentKind,
        agentId,
        cwd: effectiveCwd,
        tool: event.toolName,
        ruleId: check.ruleId,
        trigger: check.label,
        preview: clipHeadTail(redactedFull, 200),
        decision: "ask_denied",
        backend: judge.backend,
        judgeModel: judge.judgeModel,
        stage: judge.stage,
        stage2Veto: judge.stage2Veto || undefined,
        pAllow: Number(judge.pAllow.toFixed(3)),
        reasonTag: judge.reasonTag,
        latencyMs: judge.latencyMs,
        error: judge.error,
      })
      return {
        block: true,
        reason: `User declined ${event.toolName} (${check.label}; ${reasonSummary}).`,
      }
    } catch (err) {
      stats.errors++
      const msg = redactSecrets(err instanceof Error ? err.message : String(err))
      appendAuditLog({ event: "internal_error_fail_closed", tool: event.toolName, error: msg })
      return {
        block: true,
        reason: `Safety judge internal error (fail-closed): ${msg}`,
      }
    }
  })
}
