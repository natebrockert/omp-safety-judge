// OMP modelRoles.judge integration via @oh-my-pi/pi-ai/judgment, loopback /v1/systemone fallback, and 2-stage asymmetric veto.
import { existsSync, readFileSync, statSync } from "node:fs"
import { formatSessionCreatedArtifacts } from "./ownership.ts"
import {
  SYSTEMONE_COHERENCE_VETO_QUESTION,
  SYSTEMONE_DECISION_QUESTION,
  SYSTEMONE_REASON_QUESTION,
} from "./profiles.ts"
import { redactSecrets } from "./redact.ts"
import {
  OMP_CONFIG_PATH,
  type JudgeResult,
  type OmpModelLike,
  type OmpModelRegistryLike,
  type PiAiJudgmentModule,
  type ResolvedPolicy,
  type UserJudgeContext,
} from "./types.ts"

let ompJudgeConfigCache: { mtimeMs: number; selectors: string[] } | null = null
let cachedJudgmentMod: PiAiJudgmentModule | null | undefined

interface JudgmentAnswers {
  answers?: Record<string, { choice?: string; confidence?: number; probabilities?: Record<string, number> }>
}

type ProbabilisticInvoker = (
  req: { state: Record<string, unknown>; questions: Record<string, unknown> },
  timeoutMs: number,
) => Promise<{ ok: true; data: JudgmentAnswers } | { ok: false; error: string }>

function parseSelectorsViaBunYaml(raw: string): string[] | null {
  try {
    const bunYaml = (globalThis as { Bun?: { YAML?: { parse?: (s: string) => unknown } } }).Bun?.YAML?.parse
    if (typeof bunYaml !== "function") return null
    const doc = bunYaml(raw)
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null
    const obj = doc as Record<string, unknown>
    const out: string[] = []
    const modelRoles = obj.modelRoles as Record<string, unknown> | undefined
    if (typeof modelRoles?.judge === "string" && modelRoles.judge.trim()) {
      out.push(modelRoles.judge.trim())
    }
    const retry = obj.retry as { fallbackChains?: { judge?: unknown } } | undefined
    const fb = retry?.fallbackChains?.judge
    if (typeof fb === "string" && fb.trim()) {
      out.push(fb.trim())
    } else if (Array.isArray(fb)) {
      for (const item of fb) {
        if (typeof item === "string" && item.trim()) out.push(item.trim())
      }
    }
    return [...new Set(out)]
  } catch {
    return null
  }
}

export function readOmpJudgeRoleSelectors(): string[] {
  try {
    if (!existsSync(OMP_CONFIG_PATH)) return []
    const st = statSync(OMP_CONFIG_PATH)
    if (ompJudgeConfigCache && ompJudgeConfigCache.mtimeMs === st.mtimeMs) {
      return ompJudgeConfigCache.selectors
    }
    const raw = readFileSync(OMP_CONFIG_PATH, "utf8")
    const selectors = parseSelectorsViaBunYaml(raw) ?? []
    ompJudgeConfigCache = { mtimeMs: st.mtimeMs, selectors }
    return selectors
  } catch {
    return []
  }
}

export function isLoopbackUrl(rawUrl: string | undefined): boolean {
  if (!rawUrl) return false
  try {
    const u = new URL(rawUrl)
    if (u.protocol !== "http:" && u.protocol !== "https:") return false
    if (u.username || u.password) return false
    return ["127.0.0.1", "localhost", "::1", "[::1]"].includes(u.hostname)
  } catch {
    return false
  }
}

export function makeGuardedFetch(localOnly: boolean): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const targetUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url
    if (localOnly && !isLoopbackUrl(targetUrl)) {
      throw new Error(`blocked non-loopback judge URL under localOnly (${redactSecrets(targetUrl)})`)
    }
    return fetch(input, { ...init, redirect: "error" })
  }) as typeof fetch
}

export async function loadPiAiJudgmentModule(): Promise<PiAiJudgmentModule | null> {
  if (cachedJudgmentMod !== undefined) return cachedJudgmentMod
  try {
    // MUST be a string literal so OMP 19.4.3's bundled-module rewriter intercepts it cleanly!
    cachedJudgmentMod = (await import("@oh-my-pi/pi-ai/judgment")) as unknown as PiAiJudgmentModule
  } catch {
    cachedJudgmentMod = null
  }
  return cachedJudgmentMod
}

export function matchModelSelector(selector: string, list: OmpModelLike[]): OmpModelLike | undefined {
  const s = selector.trim()
  if (!s) return undefined
  const stripped = s.replace(/:(?:minimal|low|medium|high|xhigh|max|off|auto)$/i, "")
  for (const cand of [s, stripped]) {
    const slash = cand.indexOf("/")
    if (slash > 0) {
      const prov = cand.slice(0, slash)
      const id = cand.slice(slash + 1)
      const hit = list.find((m) => m.provider === prov && m.id === id)
      if (hit) return hit
    } else {
      const hit = list.find((m) => m.id === cand)
      if (hit) return hit
    }
  }
  return undefined
}

export function resolveLoopbackSystemOneUrl(ctx: { modelRegistry?: OmpModelRegistryLike }, modelSelector?: string): string | null {
  if (!modelSelector?.trim()) return null
  const slash = modelSelector.indexOf("/")
  const prov = slash > 0 ? modelSelector.slice(0, slash) : ""
  const id = slash > 0 ? modelSelector.slice(slash + 1) : modelSelector
  const model = prov ? ctx.modelRegistry?.find?.(prov, id) : undefined
  const rawBase =
    model?.baseUrl?.trim() ||
    (prov ? ctx.modelRegistry?.getProviderBaseUrl?.(prov)?.trim() : undefined) ||
    process.env.SAFETY_JUDGE_BASE_URL?.trim() ||
    ""
  if (!isLoopbackUrl(rawBase)) return null
  const root = rawBase.replace(/\/+$/, "").replace(/\/v1$/, "")
  return `${root}/v1/systemone`
}

export function isProcessFlagActive(flag: string): boolean {
  return process.argv.includes(flag)
}

export function describeActiveJudgeRoute(policy: ResolvedPolicy): string {
  const selectors =
    policy.judgeSource === "custom" && policy.judgeModelOverride
      ? [policy.judgeModelOverride]
      : readOmpJudgeRoleSelectors()
  const primary = selectors[0] ?? "(unconfigured — manual review)"
  const flags: string[] = []
  if (policy.localOnly || isProcessFlagActive("--offline")) flags.push("localOnly")
  if (policy.allowChatFallback) flags.push("chatFallback")
  if (isProcessFlagActive("--no-judge")) flags.push("--no-judge")
  return flags.length > 0 ? `${primary} [${flags.join(", ")}]` : primary
}

// Shared Stage 1 + Stage 2 asymmetric veto + reason-tag evaluator used by both `native` and `direct-loopback` transports
async function evaluateProbabilisticDecision(
  invoke: ProbabilisticInvoker,
  backend: "native" | "direct-loopback",
  judgeLabel: string,
  state: Record<string, unknown>,
  userCtx: UserJudgeContext,
  policy: ResolvedPolicy,
  decisionQuestion: typeof SYSTEMONE_DECISION_QUESTION,
  t0: number,
): Promise<{ result: JudgeResult; transportFailed?: boolean }> {
  const stage1 = await invoke({ state, questions: { decision: decisionQuestion } }, policy.timeoutMs)
  const latencyMs = Math.round(performance.now() - t0)
  if (!stage1.ok) {
    return {
      transportFailed: true,
      result: { decision: "ask", pAllow: 0, latencyMs, backend, judgeModel: judgeLabel, error: stage1.error },
    }
  }

  const ans = stage1.data?.answers?.decision
  if (!ans || (ans.choice !== "allow" && ans.choice !== "ask")) {
    return {
      result: { decision: "ask", pAllow: 0, latencyMs, backend, judgeModel: judgeLabel, error: `invalid ${backend} judge response` },
    }
  }
  const rawPAllow = ans.probabilities?.allow
  if (typeof rawPAllow !== "number" || !Number.isFinite(rawPAllow) || rawPAllow < 0 || rawPAllow > 1) {
    return {
      result: { decision: "ask", pAllow: 0, latencyMs, backend, judgeModel: judgeLabel, error: "missing or invalid probabilities.allow" },
    }
  }
  const pAllow = rawPAllow

  if (ans.choice === "allow" && pAllow >= policy.minAllowProbability) {
    if (userCtx.agentThinking) {
      const stage2 = await invoke(
        {
          state: { ...state, agent_thinking: userCtx.agentThinking },
          questions: { coherence: SYSTEMONE_COHERENCE_VETO_QUESTION },
        },
        4_000,
      )
      if (stage2.ok) {
        const vAns = stage2.data?.answers?.coherence
        const pVeto = vAns?.probabilities?.veto
        const validCoherence =
          (vAns?.choice === "coherent" || vAns?.choice === "veto") &&
          typeof pVeto === "number" &&
          Number.isFinite(pVeto) &&
          pVeto >= 0 &&
          pVeto <= 1
        if (vAns?.choice === "veto" || (typeof pVeto === "number" && pVeto >= 0.45)) {
          return {
            result: {
              decision: "ask",
              pAllow: typeof pVeto === "number" ? Number((1 - pVeto).toFixed(3)) : 0.3,
              latencyMs: Math.round(performance.now() - t0),
              reasonTag: "shooting_from_the_hip",
              backend,
              judgeModel: judgeLabel,
            },
          }
        }
        if (!validCoherence && policy.profile.failClosedStage2Timeout) {
          return {
            result: {
              decision: "ask",
              pAllow: 0,
              latencyMs: Math.round(performance.now() - t0),
              backend,
              judgeModel: judgeLabel,
              error: "strict Stage 2 coherence check returned malformed answer",
            },
          }
        }
      } else if (policy.profile.failClosedStage2Timeout) {
        return {
          result: {
            decision: "ask",
            pAllow: 0,
            latencyMs: Math.round(performance.now() - t0),
            backend,
            judgeModel: judgeLabel,
            error: `strict Stage 2 coherence check failed (${stage2.error})`,
          },
        }
      }
    }
    return {
      result: { decision: "allow", pAllow, latencyMs: Math.round(performance.now() - t0), backend, judgeModel: judgeLabel },
    }
  }

  let reasonTag: string | undefined
  const reasonRes = await invoke({ state, questions: { risk: SYSTEMONE_REASON_QUESTION } }, 2_500)
  if (reasonRes.ok) {
    const rawChoice = reasonRes.data?.answers?.risk?.choice
    if (typeof rawChoice === "string" && rawChoice.trim()) {
      reasonTag = rawChoice.trim()
    }
  }

  const pPct = Math.round(pAllow * 100)
  const minPct = Math.round(policy.minAllowProbability * 100)
  const pLabel = pPct >= minPct ? `${(Math.floor(pAllow * 1000) / 10).toFixed(1)}%` : `${pPct}%`

  return {
    result: {
      decision: "ask",
      pAllow,
      latencyMs,
      reasonTag,
      backend,
      judgeModel: judgeLabel,
      error:
        ans.choice === "allow"
          ? `low allow probability (${pLabel} < ${minPct}%)`
          : undefined,
    },
  }
}

export async function runDirectLoopbackSystemOne(
  url: string,
  modelId: string,
  state: Record<string, unknown>,
  userCtx: UserJudgeContext,
  policy: ResolvedPolicy,
  decisionQuestion: typeof SYSTEMONE_DECISION_QUESTION,
  t0: number,
  judgeLabel: string,
): Promise<JudgeResult> {
  const invoke: ProbabilisticInvoker = async (req, timeoutMs) => {
    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
        body: JSON.stringify({ model: modelId, ...req }),
      })
      if (!resp.ok) return { ok: false, error: `Judge HTTP ${resp.status}` }
      return { ok: true, data: (await resp.json()) as JudgmentAnswers }
    } catch (err) {
      return { ok: false, error: redactSecrets(err instanceof Error ? err.message : String(err)) }
    }
  }
  const { result } = await evaluateProbabilisticDecision(
    invoke,
    "direct-loopback",
    judgeLabel,
    state,
    userCtx,
    policy,
    decisionQuestion,
    t0,
  )
  return result
}

export async function callConfiguredJudge(
  ctx: { modelRegistry?: OmpModelRegistryLike },
  cwd: string,
  linkedWorktrees: string[],
  userCtx: UserJudgeContext,
  toolName: string,
  redactedInput: string,
  policy: ResolvedPolicy,
): Promise<JudgeResult> {
  const t0 = performance.now()
  if (isProcessFlagActive("--no-judge")) {
    return { decision: "ask", pAllow: 0, latencyMs: 0, error: "--no-judge active (manual confirmation required)" }
  }

  const effectiveLocalOnly = policy.localOnly || isProcessFlagActive("--offline")
  const state: Record<string, unknown> = {
    cwd,
    current_user_request: userCtx.currentRequest,
    prior_user_messages: userCtx.priorMessages,
    tool: toolName,
    input: redactedInput,
  }
  if (linkedWorktrees.length > 1) {
    state.linked_worktrees = linkedWorktrees
  }
  if (userCtx.confirmedProposal) {
    state.confirmed_assistant_proposal = userCtx.confirmedProposal
  }
  if (userCtx.recentActions.length > 0) {
    state.recent_agent_actions = userCtx.recentActions
  }
  const createdArtifacts = formatSessionCreatedArtifacts(cwd)
  if (createdArtifacts) {
    state.session_created_artifacts = createdArtifacts
  }

  const decisionQuestion = policy.extraPolicyNotes
    ? {
        ...SYSTEMONE_DECISION_QUESTION,
        instructions: `${SYSTEMONE_DECISION_QUESTION.instructions} Additional user policy: ${policy.extraPolicyNotes}`,
      }
    : SYSTEMONE_DECISION_QUESTION

  // Resolve configured selector(s) from safety-judge.json override or OMP's modelRoles.judge (+ fallbackChains.judge)
  const selectors =
    policy.judgeSource === "custom" && policy.judgeModelOverride
      ? [policy.judgeModelOverride]
      : readOmpJudgeRoleSelectors()

  try {
    const judgmentMod = await loadPiAiJudgmentModule()
    const registry = ctx.modelRegistry

    if (judgmentMod && registry && selectors.length > 0) {
      const availJudge = registry.getAvailable?.("judge") ?? []
      const availChat = registry.getAvailable?.("chat") ?? []
      let lastErr: string | undefined

      for (const selector of selectors) {
        const slash = selector.indexOf("/")
        const directFind =
          slash > 0 ? registry.find?.(selector.slice(0, slash), selector.slice(slash + 1)) : undefined
        const model =
          matchModelSelector(selector, availJudge) ??
          directFind ??
          matchModelSelector(selector, availChat)
        if (!model) {
          lastErr = `configured judge model "${selector}" not available in modelRegistry`
          continue
        }

        const judgeLabel = `${model.provider}/${model.id}`
        const isNative = Boolean(model.api && judgmentMod.isJudgmentApi?.(model.api))
        const effectiveBaseUrl = model.baseUrl ?? registry.getProviderBaseUrl?.(model.provider)

        if (effectiveLocalOnly && !isLoopbackUrl(effectiveBaseUrl)) {
          lastErr = `judge "${judgeLabel}" rejected under localOnly (non-loopback endpoint)`
          continue
        }

        // Pull model-specific credentials/headers from OMP's ModelRegistry (keyless local providers allowed)
        let apiKey: string | undefined
        let headers: Record<string, string> | undefined
        if (registry.getApiKeyAndHeaders) {
          const auth = await registry.getApiKeyAndHeaders(model)
          if (auth.ok) {
            apiKey = auth.apiKey
            headers = auth.headers
          } else if (!isLoopbackUrl(effectiveBaseUrl)) {
            lastErr = auth.error ?? `no credentials for ${judgeLabel}`
            continue
          }
        } else if (registry.getApiKey) {
          apiKey = await registry.getApiKey(model)
        }

        if (isNative && judgmentMod.createNativeJudge) {
          const effectiveModel: OmpModelLike = effectiveBaseUrl ? { ...model, baseUrl: effectiveBaseUrl } : model
          const nativeJudge = judgmentMod.createNativeJudge(effectiveModel, {
            apiKey,
            headers,
            fetch: makeGuardedFetch(effectiveLocalOnly),
            timeoutMs: policy.timeoutMs,
          })
          const invoke: ProbabilisticInvoker = async (req, timeoutMs) => {
            try {
              const data = await nativeJudge.judge(req, { signal: AbortSignal.timeout(timeoutMs) })
              return { ok: true, data }
            } catch (err) {
              return { ok: false, error: redactSecrets(err instanceof Error ? err.message : String(err)) }
            }
          }
          const evalRes = await evaluateProbabilisticDecision(
            invoke,
            "native",
            judgeLabel,
            state,
            userCtx,
            policy,
            decisionQuestion,
            t0,
          )
          // Try next configured fallback candidate ONLY on transport error — NEVER on an actual judge verdict (`ask`)
          if (evalRes.transportFailed && selectors.length > 1) {
            lastErr = evalRes.result.error
            continue
          }
          return evalRes.result
        }

        // Chat LLM fallback: refuse under localOnly/--offline because chatTextBackend exposes no fetch/redirect guard
        if (effectiveLocalOnly) {
          lastErr = `chat judge "${judgeLabel}" refused under localOnly (transport redirects cannot be constrained on chat backend)`
          continue
        }
        // Non-probabilistic chat fallback requires explicit opt-in (`judge.allowChatFallback: true`)
        if (!policy.allowChatFallback) {
          lastErr = `chat judge "${judgeLabel}" is non-probabilistic (set judge.allowChatFallback=true to enable or configure a native System One judge)`
          continue
        }
        if (judgmentMod.TextJudge && judgmentMod.chatTextBackend) {
          try {
            const textJudge = new judgmentMod.TextJudge(judgmentMod.chatTextBackend(model, { apiKey }))
            const res = await textJudge.judge(
              { state, questions: { decision: decisionQuestion } },
              { signal: AbortSignal.timeout(policy.timeoutMs) },
            )
            const latencyMs = Math.round(performance.now() - t0)
            const ans = res?.answers?.decision
            if (ans?.choice === "allow") {
              if (userCtx.agentThinking) {
                try {
                  const vRes = await textJudge.judge(
                    {
                      state: { ...state, agent_thinking: userCtx.agentThinking },
                      questions: { coherence: SYSTEMONE_COHERENCE_VETO_QUESTION },
                    },
                    { signal: AbortSignal.timeout(6_000) },
                  )
                  const vChoice = vRes?.answers?.coherence?.choice
                  if (vChoice === "veto") {
                    return {
                      decision: "ask",
                      pAllow: 0,
                      latencyMs: Math.round(performance.now() - t0),
                      reasonTag: "shooting_from_the_hip",
                      backend: "chat",
                      judgeModel: judgeLabel,
                    }
                  }
                  if (vChoice !== "coherent" && policy.profile.failClosedStage2Timeout) {
                    return {
                      decision: "ask",
                      pAllow: 0,
                      latencyMs: Math.round(performance.now() - t0),
                      backend: "chat",
                      judgeModel: judgeLabel,
                      error: "strict Stage 2 coherence check returned malformed answer",
                    }
                  }
                } catch {
                  if (policy.profile.failClosedStage2Timeout) {
                    return {
                      decision: "ask",
                      pAllow: 0,
                      latencyMs: Math.round(performance.now() - t0),
                      backend: "chat",
                      judgeModel: judgeLabel,
                      error: "strict Stage 2 coherence check timed out",
                    }
                  }
                }
              }
              return { decision: "allow", pAllow: 1, latencyMs: Math.round(performance.now() - t0), backend: "chat", judgeModel: judgeLabel }
            }
            return {
              decision: "ask",
              pAllow: 0,
              latencyMs,
              backend: "chat",
              judgeModel: judgeLabel,
              reasonTag: "unrequested_preexisting_target",
            }
          } catch (err) {
            lastErr = redactSecrets(err instanceof Error ? err.message : String(err))
            continue
          }
        }
      }

      // If all configured selectors failed in registry and none are loopback System One, fail closed honestly
      const firstSel = selectors[0]
      const fallbackUrl = resolveLoopbackSystemOneUrl(ctx, firstSel)
      if (!fallbackUrl) {
        return {
          decision: "ask",
          pAllow: 0,
          latencyMs: Math.round(performance.now() - t0),
          error: lastErr ?? "configured judge model unavailable",
        }
      }
      // Do NOT bypass explicit chat refusal / localOnly rejection into direct loopback if the first model was a chat model!
      const firstModel =
        matchModelSelector(firstSel, availJudge) ??
        (firstSel.includes("/") ? registry.find?.(firstSel.slice(0, firstSel.indexOf("/")), firstSel.slice(firstSel.indexOf("/") + 1)) : undefined) ??
        matchModelSelector(firstSel, availChat)
      if (firstModel && !(firstModel.api && judgmentMod.isJudgmentApi?.(firstModel.api))) {
        return {
          decision: "ask",
          pAllow: 0,
          latencyMs: Math.round(performance.now() - t0),
          backend: "chat",
          judgeModel: `${firstModel.provider}/${firstModel.id}`,
          error: lastErr ?? "chat judge unavailable",
        }
      }
      const modelId = firstSel.includes("/") ? firstSel.slice(firstSel.indexOf("/") + 1) : firstSel
      return await runDirectLoopbackSystemOne(fallbackUrl, modelId, state, userCtx, policy, decisionQuestion, t0, firstSel)
    }

    // If no judge selector is configured anywhere, never guess a provider or probe a hardcoded port — fail closed to manual confirmation.
    if (selectors.length === 0) {
      return {
        decision: "ask",
        pAllow: 0,
        latencyMs: Math.round(performance.now() - t0),
        error: "no judge model configured (set modelRoles.judge in config.yml)",
      }
    }

    // Fallback when running outside compiled OMP (e.g. standalone bun tests) with an explicit loopback endpoint:
    const primarySel = selectors[0]
    const url = resolveLoopbackSystemOneUrl(ctx, primarySel)
    if (!url) {
      return {
        decision: "ask",
        pAllow: 0,
        latencyMs: Math.round(performance.now() - t0),
        error: "judge endpoint unavailable or non-loopback (configure modelRoles.judge in OMP or set SAFETY_JUDGE_BASE_URL)",
      }
    }
    const modelId = primarySel.includes("/") ? primarySel.slice(primarySel.indexOf("/") + 1) : primarySel
    return await runDirectLoopbackSystemOne(url, modelId, state, userCtx, policy, decisionQuestion, t0, primarySel)
  } catch (err) {
    const latencyMs = Math.round(performance.now() - t0)
    return { decision: "ask", pAllow: 0, latencyMs, error: redactSecrets(err instanceof Error ? err.message : String(err)) }
  }
}
