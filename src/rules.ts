// Risk rule matching, grant scope derivation, and tool_call risk assessment.
import { lstatSync, readdirSync } from "node:fs"
import { basename, dirname, join } from "node:path"
import { getActivePolicy, isInsideWorkspaceOrTemp, isProtectedPath } from "./config.ts"
import {
  isVerifiedReadOnlyScript,
  isVerifiedReadOnlySshCommand,
  listRemoteInvocations,
} from "./readonly.ts"
import {
  collectNestedExecutableScripts,
  extractShellStringsFromCode,
  normalizeBashForScan,
  parseCommandTokens,
  skipLeadingWrappers,
  splitShellStatements,
  stripHeredocBodies,
  stringifyToolInput,
} from "./shell.ts"
import {
  classifyInternalWriteUri,
  cleanHashlinePathToken,
  extractEditTargets,
  extractTargetPaths,
  hasNonFileUriScheme,
  matchesSelfExt,
  resolveLexical,
  resolveRealTarget,
} from "./paths.ts"
import {
  BASH_RISK_RULES,
  EVAL_DIRECT_RISK_RULES,
  EVAL_FS_MUTATES_PAT,
  EVAL_SHELL_CALL_PAT,
  EXTERNAL_MUTATING_VERB_PAT,
  FAST_ALLOW_TOOLS,
  INLINE_INTERP_CALL_PAT,
  INLINE_INTERP_DELETION_PAT,
  PROTECTED_TEXT_PAT,
  isRuleActiveForProfile,
} from "./profiles.ts"
import { classifyProtectedToken, findProtectedMutationInScript, hasEffectiveCwdMutation } from "./protected.ts"
import {
  MAX_INPUT_CHARS,
  type GrantCandidate,
  type ResolvedPolicy,
  type RiskAssessment,
  type RuleMatch,
  type ShellWord,
} from "./types.ts"

function isUnscopableRemoteInvocation(inv: ReturnType<typeof listRemoteInvocations>[number]): boolean {
  return Boolean(inv.hasUnsafeOption || !inv.dest || /[\s$`]/.test(inv.dest))
}

const GIT_GLOBAL_VALUE_FLAGS = new Set([
  "-C",
  "-c",
  "--git-dir",
  "--work-tree",
  "--namespace",
  "--super-prefix",
  "--config-env",
  "--exec-path",
])

function matchesCmdBin(bin: string, allowed: string[]): boolean {
  for (const cand of allowed) {
    if (cand.endsWith("*")) {
      if (bin.startsWith(cand.slice(0, -1))) return true
    } else if (bin === cand) {
      return true
    }
  }
  return false
}

function parseGitInvocation(words: ShellWord[], cmdIdx: number): { subcommand?: string; sanitizedCmd: string } {
  let i = cmdIdx + 1
  while (i < words.length) {
    const w = words[i].unquoted
    if (w === "--") {
      i++
      break
    }
    if (!w.startsWith("-")) break
    if (GIT_GLOBAL_VALUE_FLAGS.has(w)) {
      i += 2
      continue
    }
    i++
  }
  if (i >= words.length) return { sanitizedCmd: "git" }
  const subcommand = words[i].unquoted.toLowerCase()
  const rest: string[] = [subcommand]
  let pastDD = false
  for (let j = i + 1; j < words.length; j++) {
    const w = words[j].unquoted
    if (!pastDD && w === "--") {
      pastDD = true
      rest.push(w)
      continue
    }
    if (!pastDD && (w === "-m" || w === "--message" || w === "-F" || w === "--file")) {
      // Omit message text so prose inside `-m "..."` never false-triggers git subcommand flag regexes
      j++
      continue
    }
    if (!pastDD && (w.startsWith("--message=") || w.startsWith("-m") && w.length > 2)) {
      continue
    }
    rest.push(w)
  }
  return { subcommand, sanitizedCmd: `git ${rest.join(" ")}` }
}

const DOCKER_VERB_PAT =
  /^docker(?:-compose)?(?:\s+-[a-zA-Z0-9-]+(?:=[^\s;&|\n]+)?(?:\s+(?!-)[^\s;&|\n]+)?){0,4}(?:\s+(?:compose|system|container|image|volume|network|builder|stack|service|swarm))?(?:\s+-[a-zA-Z0-9-]+(?:=[^\s;&|\n]+)?(?:\s+(?!-)[^\s;&|\n]+)?){0,4}\s+(rm|rmi|prune|stop|kill|down|restart|up|pull|run)\b/

export function deriveBashGrantScopes(
  ruleLabel: string,
  joinedCmd: string,
  remoteInvocations: ReturnType<typeof listRemoteInvocations> = listRemoteInvocations(joinedCmd),
  nestedScripts: readonly string[] = [],
): { scopeId: string; shortLabel: string }[] | null {
  if (ruleLabel === "remote SSH/SCP/SFTP") {
    if (remoteInvocations.length === 0) return null
    const seen = new Set<string>()
    const scopes: { scopeId: string; shortLabel: string }[] = []
    for (const inv of remoteInvocations) {
      if (isUnscopableRemoteInvocation(inv)) return null
      const target = inv.port ? `${inv.dest}:${inv.port}` : inv.dest!
      const scopeId = `${inv.bin}:${target}`
      if (!seen.has(scopeId)) {
        seen.add(scopeId)
        scopes.push({ scopeId, shortLabel: `${inv.bin} (${target})` })
      }
    }
    return scopes.length > 0 ? scopes : null
  }
  if (ruleLabel === "docker lifecycle/cleanup" || ruleLabel === "docker-compose lifecycle") {
    const verbs = new Set<string>()
    for (const script of [joinedCmd, ...nestedScripts]) {
      const { outer } = stripHeredocBodies(script)
      for (const pipe of splitShellStatements(outer)) {
        for (const seg of pipe) {
          const { words } = parseCommandTokens(seg)
          const cmdIdx = skipLeadingWrappers(words)
          if (cmdIdx >= words.length) continue
          const bin = basename(words[cmdIdx].unquoted).toLowerCase()
          if (bin !== "docker" && bin !== "docker-compose") continue
          const unquotedCmd = `${bin} ${words.slice(cmdIdx + 1).map((w) => w.unquoted).join(" ")}`
          const m = unquotedCmd.match(DOCKER_VERB_PAT)
          if (m?.[1]) verbs.add(m[1])
        }
      }
    }
    if (verbs.size !== 1) return null
    const [action] = verbs
    return [{ scopeId: `docker:${action}`, shortLabel: `docker ${action}` }]
  }
  return [{ scopeId: `rule:${ruleLabel}`, shortLabel: ruleLabel }]
}

export function findMatchOffset(pattern: RegExp, text: string): number {
  const m = pattern.exec(text)
  return m ? m.index : -1
}

export function matchAllBashRules(cmd: string, policy = getActivePolicy()): RuleMatch[] {
  const joined = cmd.replace(/\\\r?\n/g, "")
  const dequoted = normalizeBashForScan(cmd)
  const hits: RuleMatch[] = []
  const seenIds = new Set<string>()
  const pushHit = (rule: RuleMatch["rule"], offset: number) => {
    if (seenIds.has(rule.id)) return
    seenIds.add(rule.id)
    hits.push({ rule, offset })
  }

  const activeRules = [
    ...BASH_RISK_RULES.filter((r) => isRuleActiveForProfile(r, policy.profileName)),
    ...policy.extraRiskRules,
  ]
  const cmdRules = activeRules.filter((r) => r.cmdBins && r.cmdBins.length > 0)
  const pipeRules = activeRules.filter((r) => r.pipeUpstreamBins && r.pipeDownstreamBins)
  const fullScriptRules = activeRules.filter((r) => !r.cmdBins && !r.pipeUpstreamBins)
  const sudoRule = cmdRules.find((r) => r.id === "privileged-sudo")

  const pipelines = splitShellStatements(joined)
  let searchFrom = 0
  for (const pipe of pipelines) {
    const parsedPipe = pipe.map((seg) => {
      const trimmed = seg.trim()
      const idxInJoined = trimmed ? joined.indexOf(trimmed, searchFrom) : -1
      const offset = idxInJoined >= 0 ? idxInJoined : trimmed ? joined.indexOf(trimmed) : -1
      if (idxInJoined >= 0) searchFrom = idxInJoined + trimmed.length
      const { words } = parseCommandTokens(seg)
      const cmdIdx = skipLeadingWrappers(words)
      const hasSudoWrapper = words.slice(0, cmdIdx).some((w) => basename(w.unquoted).toLowerCase() === "sudo")
      const bin = cmdIdx < words.length ? basename(words[cmdIdx].unquoted).toLowerCase() : ""
      const unquotedCmd =
        cmdIdx < words.length
          ? `${bin}${cmdIdx + 1 < words.length ? ` ${words.slice(cmdIdx + 1).map((w) => w.unquoted).join(" ")}` : ""}`
          : ""
      return { seg, words, cmdIdx, bin, hasSudoWrapper, unquotedCmd, offset }
    })

    for (const ps of parsedPipe) {
      if (ps.hasSudoWrapper && sudoRule) {
        pushHit(sudoRule, ps.offset)
      }
      if (!ps.bin) continue
      const gitInfo = ps.bin === "git" ? parseGitInvocation(ps.words, ps.cmdIdx) : null
      for (const rule of cmdRules) {
        if (seenIds.has(rule.id)) continue
        if (!matchesCmdBin(ps.bin, rule.cmdBins!)) continue
        if (rule.gitSubcommands) {
          if (!gitInfo?.subcommand || !rule.gitSubcommands.includes(gitInfo.subcommand)) continue
          if (rule.pattern.test(gitInfo.sanitizedCmd)) {
            pushHit(rule, ps.offset)
          }
          continue
        }
        if (rule.pattern.test(ps.seg) || rule.pattern.test(ps.unquotedCmd)) {
          pushHit(rule, ps.offset)
        }
      }
    }

    if (parsedPipe.length > 1 && pipeRules.length > 0) {
      for (const rule of pipeRules) {
        if (seenIds.has(rule.id)) continue
        for (let i = 0; i < parsedPipe.length - 1; i++) {
          if (!parsedPipe[i].bin || !matchesCmdBin(parsedPipe[i].bin, rule.pipeUpstreamBins!)) continue
          for (let j = i + 1; j < parsedPipe.length; j++) {
            if (!parsedPipe[j].bin || !matchesCmdBin(parsedPipe[j].bin, rule.pipeDownstreamBins!)) continue
            const rawSlice = parsedPipe.slice(i, j + 1).map((p) => p.seg).join(" | ")
            const unquotedSlice = parsedPipe.slice(i, j + 1).map((p) => p.unquotedCmd).join(" | ")
            if (rule.pattern.test(rawSlice) || rule.pattern.test(unquotedSlice)) {
              pushHit(rule, parsedPipe[i].offset)
              break
            }
          }
          if (seenIds.has(rule.id)) break
        }
      }
    }
  }

  for (const rule of fullScriptRules) {
    const o1 = findMatchOffset(rule.pattern, joined)
    const o2 = o1 >= 0 ? o1 : findMatchOffset(rule.pattern, dequoted)
    if (o2 >= 0) {
      pushHit(rule, o2)
    }
  }
  return hits
}

export function pickPrimaryMatch(hits: RuleMatch[]): RuleMatch | undefined {
  let primary: RuleMatch | undefined
  for (const h of hits) {
    if (h.rule.protected) return h
    if (!primary) {
      primary = h
    } else if (h.rule.forceAsk && !primary.rule.forceAsk) {
      primary = h
    } else if (h.rule.blockHeadless && !primary.rule.blockHeadless && !primary.rule.forceAsk) {
      primary = h
    }
  }
  return primary
}

export function isTrustedTool(toolName: string, policy: ResolvedPolicy): boolean {
  if (FAST_ALLOW_TOOLS.has(toolName)) return true
  return policy.trustedToolPrefixes.some((p) => toolName === p || toolName.startsWith(p))
}

const READONLY_LSP_ACTIONS = new Set([
  "hover",
  "definition",
  "type_definition",
  "typedefinition",
  "implementation",
  "references",
  "symbols",
  "document_symbols",
  "documentsymbols",
  "workspace_symbols",
  "workspacesymbols",
  "diagnostics",
  "incoming_calls",
  "outgoing_calls",
  "call_hierarchy",
  "signature_help",
  "signaturehelp",
  "capabilities",
  "status",
  "servers",
  "list",
  "inspect",
  "reload",
])

const GRANTABLE_LSP_MUTATION_ACTIONS = new Set([
  "rename",
  "rename_file",
  "renamefile",
  "code_actions",
  "code_action",
  "codeaction",
  "format",
])

function isReadOnlyLspCall(action: string, input: Record<string, unknown>): boolean {
  if (!action) return false
  if (READONLY_LSP_ACTIONS.has(action)) return true
  // OMP `code_actions` lists available actions unless `apply: true` is passed
  if (action === "code_actions" && input.apply !== true) return true
  // OMP `rename` and `rename_file` return a preview without modifying files when `apply: false`
  if ((action === "rename" || action === "rename_file" || action === "renamefile") && input.apply === false) return true
  return false
}

const MAX_RENAME_DIR_SCAN_ENTRIES = 500
const MAX_RENAME_DIR_SCAN_DEPTH = 8

function findProtectedChildInRenamedDir(
  srcPath: string,
  destPath: string | undefined,
  cwd: string,
  policy: ResolvedPolicy,
): { kind: "self" | "protected" | "unverifiable"; target: string } | null {
  if (hasNonFileUriScheme(srcPath)) return null
  const resolvedSrc = resolveRealTarget(srcPath, cwd)
  let st
  try {
    st = lstatSync(resolvedSrc)
  } catch {
    return null
  }
  if (!st.isDirectory()) return null

  const resolvedDest = destPath && !hasNonFileUriScheme(destPath) ? resolveLexical(destPath, cwd) : undefined
  const stack: Array<{ dir: string; rel: string; depth: number }> = [{ dir: resolvedSrc, rel: "", depth: 0 }]
  let scanned = 0

  while (stack.length > 0) {
    const cur = stack.pop()!
    if (cur.depth > MAX_RENAME_DIR_SCAN_DEPTH) {
      return { kind: "unverifiable", target: srcPath }
    }
    let entries
    try {
      entries = readdirSync(cur.dir, { withFileTypes: true })
    } catch {
      return { kind: "unverifiable", target: srcPath }
    }
    for (const ent of entries) {
      scanned++
      if (scanned > MAX_RENAME_DIR_SCAN_ENTRIES) {
        return { kind: "unverifiable", target: srcPath }
      }
      const childRel = cur.rel ? join(cur.rel, ent.name) : ent.name
      const childSrc = join(resolvedSrc, childRel)
      const childDest = resolvedDest ? join(resolvedDest, childRel) : undefined
      if (matchesSelfExt(childSrc, cwd) || (childDest && matchesSelfExt(childDest, cwd))) {
        return { kind: "self", target: childSrc }
      }
      if (isProtectedPath(childSrc, cwd, policy) || (childDest && isProtectedPath(childDest, cwd, policy))) {
        return { kind: "protected", target: childSrc }
      }
      if (ent.isDirectory() && !ent.isSymbolicLink()) {
        stack.push({ dir: childSrc, rel: childRel, depth: cur.depth + 1 })
      }
    }
  }
  return null
}

function collectLspTargetPaths(
  action: string,
  input: Record<string, unknown>,
  cwd: string,
): { paths: string[]; missingRequiredTarget: boolean; renamePairs: Array<{ src: string; dest?: string }> } {
  const paths = extractTargetPaths(input)
  let missingRequiredTarget = false
  const renamePairs: Array<{ src: string; dest?: string }> = []

  // For `rename_file`, OMP moves `file` to `new_name` (resolving bare names next to `file`'s directory).
  if (action === "rename_file" || action === "renamefile") {
    const sources = [...paths]
    const rawDest =
      typeof input.new_name === "string"
        ? input.new_name.trim()
        : typeof input.newName === "string"
          ? input.newName.trim()
          : ""
    if (!rawDest) {
      missingRequiredTarget = true
      for (const src of sources) renamePairs.push({ src })
    } else if (hasNonFileUriScheme(rawDest)) {
      paths.push(rawDest)
      for (const src of sources) renamePairs.push({ src, dest: rawDest })
    } else {
      const cleanedDest = cleanHashlinePathToken(rawDest)
      if (/[\\/]/.test(cleanedDest) || cleanedDest.startsWith("~")) {
        if (cleanedDest) paths.push(cleanedDest)
        if (cleanedDest !== rawDest) paths.push(rawDest)
        for (const src of sources) renamePairs.push({ src, dest: cleanedDest || rawDest })
      } else if (sources.length > 0) {
        for (const src of sources) {
          if (hasNonFileUriScheme(src)) {
            renamePairs.push({ src })
            continue
          }
          const resolvedSrc = resolveLexical(src, cwd)
          const dest = join(dirname(resolvedSrc), cleanedDest || rawDest)
          paths.push(dest)
          renamePairs.push({ src, dest })
        }
      } else {
        paths.push(cleanedDest || rawDest)
        missingRequiredTarget = true
      }
    }
  }

  return { paths: [...new Set(paths)], missingRequiredTarget, renamePairs }
}

const READONLY_GITHUB_OPS = new Set([
  "repo_view",
  "file_read",
  "search_issues",
  "search_prs",
  "search_code",
  "search_commits",
  "search_repos",
  "run_watch",
])

const READONLY_GITLAB_OPS = new Set([
  "repo_view",
  "file_read",
  "issue_view",
  "mr_discussions",
  "search_mrs",
  "search_issues",
  "search_code",
  "search_commits",
  "search_projects",
  "pipeline_list",
  "pipeline_view",
  "pipeline_watch",
  "job_log",
  "ci_lint",
])

const GITLAB_NON_FORCE_MUTATIONS = new Set(["mr_note", "mr_discussion_resolve", "job_retry"])

function assessForgeToolCall(
  toolName: "github" | "gitlab",
  input: Record<string, unknown>,
  wsReal: string,
  wsName: string,
  policy: ResolvedPolicy,
): RiskAssessment {
  const rawOp = typeof input.op === "string" ? input.op.trim() : ""
  const op = rawOp.toLowerCase()
  const readonlySet = toolName === "github" ? READONLY_GITHUB_OPS : READONLY_GITLAB_OPS
  if (op && readonlySet.has(op)) return { risky: false }

  const checkoutOp = toolName === "github" ? "pr_checkout" : "mr_checkout"
  const pushOp = toolName === "github" ? "pr_push" : "mr_push"
  const createOp = toolName === "github" ? "pr_create" : "mr_create"
  const updateOp = toolName === "github" ? "pr_update" : "mr_update"

  if (op === checkoutOp) {
    // OMP's pr_checkout / mr_checkout writes local `.git/config` branch remote/merge/push settings and can reset branches.
    return {
      risky: true,
      ruleId: `${toolName}-${checkoutOp.replace("_", "-")}`,
      label: `${toolName} ${checkoutOp} (writes .git/config)`,
      forceAsk: true,
      protected: true,
      blockHeadless: true,
      binaryReason: "writes .git/config and local branch refs — one-time review",
    }
  }

  if (op === pushOp) {
    const isForce = input.force === true || input.forceWithLease === true
    if (isForce) {
      return {
        risky: true,
        ruleId: `${toolName}-force-push`,
        label: `${toolName} ${pushOp} (force)`,
        blockHeadless: policy.profile.blockHeadlessNonProtected,
        grantCandidate: {
          workspace: wsReal,
          tool: toolName,
          scopeId: `${toolName}:${pushOp}_force`,
          label: `${toolName} ${pushOp} (force) in ${wsName}`,
        },
      }
    }
    if (policy.profileName === "relaxed") return { risky: false }
    return {
      risky: true,
      ruleId: `${toolName}-${pushOp.replace("_", "-")}`,
      label: `${toolName} ${pushOp}`,
      blockHeadless: policy.profile.blockHeadlessNonProtected,
      grantCandidate: {
        workspace: wsReal,
        tool: toolName,
        scopeId: `${toolName}:${pushOp}`,
        label: `${toolName} ${pushOp} in ${wsName}`,
      },
    }
  }

  if (op === createOp || op === updateOp) {
    return {
      risky: true,
      ruleId: `${toolName}-mutate`,
      label: `${toolName} ${op}`,
      blockHeadless: policy.profile.blockHeadlessNonProtected,
      grantCandidate: {
        workspace: wsReal,
        tool: toolName,
        scopeId: `${toolName}:${op}`,
        label: `${toolName} ${op} in ${wsName}`,
      },
    }
  }

  if (toolName === "gitlab" && GITLAB_NON_FORCE_MUTATIONS.has(op)) {
    if (policy.profileName === "relaxed") return { risky: false }
    return {
      risky: true,
      ruleId: "gitlab-mutate",
      label: `gitlab ${op}`,
      blockHeadless: policy.profile.blockHeadlessNonProtected,
      grantCandidate: {
        workspace: wsReal,
        tool: "gitlab",
        scopeId: `gitlab:${op}`,
        label: `gitlab ${op} in ${wsName}`,
      },
    }
  }

  return {
    risky: true,
    ruleId: `${toolName}-unknown-op`,
    label: `unrecognized ${toolName} operation (${rawOp || "none"})`,
    forceAsk: true,
    blockHeadless: true,
    binaryReason: `unrecognized ${toolName} operation — one-time review`,
  }
}

export function assessToolCall(
  toolName: string,
  input: Record<string, unknown>,
  cwd: string,
  effectiveCwd: string,
  policy = getActivePolicy(),
  liveSessionDirs?: readonly string[],
): RiskAssessment {
  const wsReal = resolveRealTarget(cwd, cwd)
  const wsName = basename(wsReal) || wsReal

  // Built-in OMP forge & managed-skill tools are dispatched before generic trusted prefixes so they cannot be accidentally exempted
  if (toolName === "github" || toolName === "gitlab") {
    return assessForgeToolCall(toolName, input, wsReal, wsName, policy)
  }

  if (toolName === "manage_skill") {
    const rawAction = typeof input.action === "string" ? input.action.trim() : ""
    const action = rawAction.toLowerCase()
    const rawName = typeof input.name === "string" ? input.name.trim() : ""
    if (!rawName || /[\\/]/.test(rawName) || rawName.includes("..")) {
      return {
        risky: true,
        ruleId: "manage-skill-invalid",
        label: `manage_skill invalid name (${rawName || "empty"})`,
        forceAsk: true,
        protected: true,
        blockHeadless: true,
        binaryReason: "invalid or traversal skill name — one-time review",
      }
    }
    if (action === "delete") {
      return {
        risky: true,
        ruleId: "manage-skill-delete",
        label: `delete managed skill (${rawName})`,
        blockHeadless: policy.profile.blockHeadlessNonProtected,
        grantCandidate: {
          workspace: wsReal,
          tool: "manage_skill",
          scopeId: "manage_skill:delete",
          label: `manage_skill delete in ${wsName}`,
        },
      }
    }
    if (action === "create" || action === "update") {
      if (!policy.profile.judgeOutsideWorkspaceWrites) return { risky: false }
      return {
        risky: true,
        ruleId: "manage-skill-write",
        label: `${action} managed skill (${rawName})`,
        blockHeadless: policy.profile.blockHeadlessNonProtected,
        grantCandidate: {
          workspace: wsReal,
          tool: "manage_skill",
          scopeId: `manage_skill:${action}`,
          label: `manage_skill ${action} in ${wsName}`,
        },
      }
    }
    return {
      risky: true,
      ruleId: "manage-skill-unknown",
      label: `unrecognized manage_skill action (${rawAction || "none"})`,
      forceAsk: true,
      blockHeadless: true,
      binaryReason: "unrecognized manage_skill action — one-time review",
    }
  }

  if (isTrustedTool(toolName, policy)) return { risky: false }

  // 0. LSP tool: allow read-only inspection actions; scale mutating workspace edits monotonically across relaxed -> balanced -> strict
  if (toolName === "lsp") {
    const rawAction = typeof input.action === "string" ? input.action.trim() : ""
    const action = rawAction.toLowerCase()
    if (isReadOnlyLspCall(action, input)) {
      return { risky: false }
    }
    const { paths: lspPaths, missingRequiredTarget, renamePairs } = collectLspTargetPaths(action, input, cwd)
    for (const p of lspPaths) {
      if (matchesSelfExt(p, cwd)) {
        return {
          risky: true,
          ruleId: "self-extension",
          label: "self-extension modification (safety-judge)",
          forceAsk: true,
          protected: true,
          blockHeadless: true,
        }
      }
      if (isProtectedPath(p, cwd, policy)) {
        return { risky: true, ruleId: "protected-path", label: `protected path (${p})`, forceAsk: true, protected: true, blockHeadless: true }
      }
    }
    for (const pair of renamePairs) {
      const childHit = findProtectedChildInRenamedDir(pair.src, pair.dest, cwd, policy)
      if (childHit?.kind === "self") {
        return {
          risky: true,
          ruleId: "self-extension",
          label: "self-extension modification (safety-judge)",
          forceAsk: true,
          protected: true,
          blockHeadless: true,
        }
      }
      if (childHit?.kind === "protected") {
        return {
          risky: true,
          ruleId: "protected-path",
          label: `protected path inside renamed dir (${childHit.target})`,
          forceAsk: true,
          protected: true,
          blockHeadless: true,
        }
      }
      if (childHit?.kind === "unverifiable") {
        return {
          risky: true,
          ruleId: "protected-path",
          label: `directory rename too large to verify protected children (${childHit.target})`,
          forceAsk: true,
          protected: true,
          blockHeadless: true,
        }
      }
    }
    for (const p of lspPaths) {
      if (hasNonFileUriScheme(p)) {
        return {
          risky: true,
          ruleId: "unresolved-write-uri",
          label: `unresolved lsp target (${p})`,
          forceAsk: true,
          blockHeadless: true,
          binaryReason: "unresolved URI target — one-time review",
        }
      }
    }
    const hasOutside = lspPaths.some((p) => !isInsideWorkspaceOrTemp(p, cwd, policy, liveSessionDirs))
    const isKnownMutation = Boolean(action && GRANTABLE_LSP_MUTATION_ACTIONS.has(action))
    const isInWorkspaceKnownMutation = Boolean(isKnownMutation && lspPaths.length > 0 && !missingRequiredTarget && !hasOutside)

    if (policy.profileName === "strict") {
      return {
        risky: true,
        ruleId: "lsp-workspace-edit",
        label: `lsp workspace edit (${rawAction || "unknown"})`,
        forceAsk: true,
        blockHeadless: true,
        binaryReason: "strict profile requires one-time review for LSP workspace edits",
      }
    }
    if (policy.profileName === "relaxed" && isInWorkspaceKnownMutation) {
      return { risky: false }
    }
    const forceOneTime = !isInWorkspaceKnownMutation && policy.profileName !== "relaxed"
    return {
      risky: true,
      ruleId: "lsp-workspace-edit",
      label: `lsp workspace edit (${rawAction || "unknown"})`,
      forceAsk: forceOneTime,
      blockHeadless: forceOneTime || (policy.profile.blockHeadlessNonProtected && !isInWorkspaceKnownMutation),
      binaryReason: isInWorkspaceKnownMutation
        ? undefined
        : !isKnownMutation
          ? `opaque or unrecognized LSP action (${rawAction || "unknown"}) — one-time review`
          : hasOutside
            ? "LSP workspace edit targets outside workspace — one-time review"
            : "LSP workspace edit missing target path — one-time review",
      grantCandidate: isInWorkspaceKnownMutation
        ? {
            workspace: wsReal,
            tool: "lsp",
            scopeId: `lsp:${action}`,
            label: `lsp ${rawAction} in ${wsName}`,
          }
        : undefined,
    }
  }

  // 1. File-editing tools: write, edit (single & multi-file paths, sloppy/apply_patch/hashline), ast_edit
  if (toolName === "write" || toolName === "edit" || toolName === "ast_edit") {
    const { paths, hasUnresolvedTarget } = extractEditTargets(input)
    const rawPatch = typeof input.input === "string" ? input.input : typeof input._input === "string" ? input._input : ""
    // Always check EVERY extracted target against the immutable/custom protected floor BEFORE missing/URI fallbacks
    for (const p of paths) {
      if (matchesSelfExt(p, cwd)) {
        return {
          risky: true,
          ruleId: "self-extension",
          label: "self-extension modification (safety-judge)",
          forceAsk: true,
          protected: true,
          blockHeadless: true,
        }
      }
      if (isProtectedPath(p, cwd, policy)) {
        return { risky: true, ruleId: "protected-path", label: `protected path (${p})`, forceAsk: true, protected: true, blockHeadless: true }
      }
    }
    if (paths.length === 0 || hasUnresolvedTarget) {
      if (rawPatch && (PROTECTED_TEXT_PAT.test(rawPatch) || classifyProtectedToken(rawPatch, policy) !== null)) {
        return { risky: true, ruleId: "protected-edit-patch", label: "protected path in edit patch", forceAsk: true, protected: true, blockHeadless: true }
      }
      return {
        risky: true,
        ruleId: "edit-missing-path",
        label: paths.length === 0 ? `${toolName} missing recognized path` : `${toolName} contains unresolved target`,
        forceAsk: true,
        protected: true,
        blockHeadless: true,
      }
    }
    const uriPaths = paths.filter((p) => hasNonFileUriScheme(p))
    const filePaths = paths.filter((p) => !hasNonFileUriScheme(p))

    let uriAssessment: RiskAssessment | undefined
    if (uriPaths.length > 0) {
      if (toolName !== "write") {
        return {
          risky: true,
          ruleId: "unresolved-write-uri",
          label: `unresolved write target (${uriPaths[0]})`,
          forceAsk: true,
          blockHeadless: true,
          binaryReason: "unresolved URI write target — one-time review",
        }
      }
      const riskyUris: RiskAssessment[] = []
      for (const p of uriPaths) {
        const classified = classifyInternalWriteUri(p)
        if (classified.kind === "unresolved") {
          return {
            risky: true,
            ruleId: "unresolved-write-uri",
            label: `unresolved write target (${p})`,
            forceAsk: true,
            blockHeadless: true,
            binaryReason: "unresolved URI write target — one-time review",
          }
        }
        if (classified.kind === "agent-message") {
          // Intra-session agent coordination (e.g. agent://Brain, agent://Main, agent://all) touches no files or external processes
          continue
        }
        if (classified.kind === "agent-control") {
          const strictForce = policy.profileName === "strict"
          riskyUris.push({
            risky: true,
            ruleId: "agent-control",
            label: `agent ${classified.action} change (${p})`,
            forceAsk: strictForce,
            blockHeadless: strictForce || policy.profile.blockHeadlessNonProtected,
            binaryReason: strictForce ? "strict profile requires one-time review for agent model/effort changes" : undefined,
            grantCandidate: strictForce
              ? undefined
              : {
                  workspace: wsReal,
                  tool: "write",
                  scopeId: `agent:control:${classified.action}`,
                  label: `agent ${classified.action} changes in ${wsName}`,
                },
          })
          continue
        }
        if (classified.kind === "agent-peer-message") {
          riskyUris.push({
            risky: true,
            ruleId: "agent-peer-message",
            label: `cross-session agent message (${p})`,
            blockHeadless: policy.profile.blockHeadlessNonProtected,
            grantCandidate: {
              workspace: wsReal,
              tool: "write",
              scopeId: `agent:peer:${classified.target}`,
              label: `agent peer messages (pid ${classified.target}) in ${wsName}`,
            },
          })
          continue
        }
        if (classified.kind === "proc-kill") {
          if (policy.profileName === "relaxed") continue
          riskyUris.push({
            risky: true,
            ruleId: "proc-kill",
            label: `process cancel (${p})`,
            blockHeadless: policy.profile.blockHeadlessNonProtected,
            grantCandidate: {
              workspace: wsReal,
              tool: "write",
              scopeId: "proc:kill",
              label: `proc:// kill in ${wsName}`,
            },
          })
          continue
        }
        // proc-mode / proc-stdin
        if (policy.profileName === "relaxed") continue
        riskyUris.push({
          risky: true,
          ruleId: "proc-control",
          label: classified.kind === "proc-mode" ? `service mode change (${p})` : `service stdin write (${p})`,
          blockHeadless: policy.profile.blockHeadlessNonProtected,
          grantCandidate: {
            workspace: wsReal,
            tool: "write",
            scopeId: "proc:control",
            label: `proc:// service control in ${wsName}`,
          },
        })
      }
      if (riskyUris.length === 1) {
        uriAssessment = riskyUris[0]
      } else if (riskyUris.length > 1) {
        const primary = riskyUris.find((r) => r.forceAsk) ?? riskyUris[0]
        uriAssessment = {
          risky: true,
          ruleId: primary.ruleId,
          label: primary.label,
          forceAsk: riskyUris.some((r) => r.forceAsk),
          blockHeadless: riskyUris.some((r) => r.blockHeadless),
          binaryReason: `multiple URI targets require one-time review (${riskyUris.map((r) => r.ruleId).join(" + ")})`,
        }
      }
      if (filePaths.length === 0) {
        return uriAssessment ?? { risky: false }
      }
    }

    if (rawPatch && /safety-judge(?:\.ts|\.json|-grants\.json)/i.test(rawPatch)) {
      return {
        risky: true,
        ruleId: "self-extension-ref",
        label: "self-extension reference in edit",
        forceAsk: true,
        protected: true,
        blockHeadless: true,
      }
    }
    const outsideDirs = new Set<string>()
    let firstOutside = ""
    for (const p of filePaths) {
      if (!isInsideWorkspaceOrTemp(p, cwd, policy, liveSessionDirs)) {
        if (!firstOutside) firstOutside = p
        outsideDirs.add(dirname(resolveRealTarget(p, cwd)))
      }
    }
    // Check destructive file deletion BEFORE outside-workspace writes so a write grant can never silently authorize deletion
    const hasNestedEditDelete =
      Array.isArray(input.edits) &&
      input.edits.some(
        (e) =>
          typeof e === "object" &&
          e !== null &&
          ((e as Record<string, unknown>).op === "delete" || (e as Record<string, unknown>).delete === true),
      )
    const isEditDelete =
      input.delete === true ||
      input.op === "delete" ||
      hasNestedEditDelete ||
      Boolean(rawPatch && (/^\*{3}\s+Delete File:/m.test(rawPatch) || /^\s*REM\s*$/m.test(rawPatch)))
    let fileAssessment: RiskAssessment | undefined
    if (isEditDelete) {
      if (outsideDirs.size > 0) {
        fileAssessment = {
          risky: true,
          ruleId: "edit-file-delete",
          label: `edit file deletion outside workspace (${firstOutside})`,
          blockHeadless: true,
          binaryReason: "file deletion outside workspace — one-time review",
        }
      } else {
        fileAssessment = {
          risky: true,
          ruleId: "edit-file-delete",
          label: "edit file deletion",
          blockHeadless: policy.profileName === "strict",
          grantCandidate: {
            workspace: wsReal,
            tool: "edit",
            scopeId: "rule:edit file deletion",
            label: `edit file deletion in ${wsName}`,
          },
        }
      }
    } else if (outsideDirs.size > 0 && policy.profile.judgeOutsideWorkspaceWrites) {
      const onlyDir = outsideDirs.size === 1 ? [...outsideDirs][0] : undefined
      fileAssessment = {
        risky: true,
        ruleId: "outside-workspace-write",
        label: `write outside workspace (${firstOutside})`,
        blockHeadless: policy.profile.blockHeadlessNonProtected,
        binaryReason: onlyDir ? undefined : `writes target ${outsideDirs.size} directories outside workspace`,
        grantCandidate: onlyDir
          ? {
              workspace: wsReal,
              tool: "file_write",
              scopeId: `dir:${onlyDir}`,
              label: `writes in ${onlyDir}`,
            }
          : undefined,
      }
    }
    if (uriAssessment && fileAssessment) {
      const primary = uriAssessment.forceAsk ? uriAssessment : fileAssessment
      return {
        risky: true,
        ruleId: primary.ruleId,
        label: primary.label,
        forceAsk: Boolean(uriAssessment.forceAsk || fileAssessment.forceAsk),
        blockHeadless: Boolean(uriAssessment.blockHeadless || fileAssessment.blockHeadless),
        binaryReason: `multiple risk targets (${uriAssessment.ruleId} + ${fileAssessment.ruleId}) — one-time review`,
      }
    }
    return uriAssessment ?? fileAssessment ?? { risky: false }
  }

  // 2. Bash tool
  if (toolName === "bash") {
    const cmd = typeof input.command === "string" ? input.command : ""
    if (!cmd.trim()) return { risky: false }

    const matchesCustomRule = policy.extraRiskRules.some((r) => r.pattern.test(cmd))
    if (!matchesCustomRule && !isProtectedPath(effectiveCwd, cwd, policy) && isVerifiedReadOnlyScript(cmd)) {
      return { risky: false }
    }

    const joined = cmd.replace(/\\\r?\n/g, "")
    const truncated = cmd.length > MAX_INPUT_CHARS
    const effectiveWsReal = resolveRealTarget(effectiveCwd, cwd)
    const effectiveWsName = basename(effectiveWsReal) || effectiveWsReal

    // Layer 2 protected checks FIRST (target-aware with sequential `cd`/var/symlink tracking; never grantable)
    if (isProtectedPath(effectiveCwd, cwd, policy) && hasEffectiveCwdMutation(cmd)) {
      return {
        risky: true,
        ruleId: "protected-cwd-mutation",
        label: `mutation inside protected dir (${effectiveCwd})`,
        forceAsk: true,
        protected: true,
        blockHeadless: true,
        truncated,
        binaryReason: `protected working directory (${effectiveCwd}) — never auto-granted`,
      }
    }
    const protHit = findProtectedMutationInScript(cmd, new Map(), effectiveCwd, false)
    if (protHit) {
      return {
        risky: true,
        ruleId: "protected-path-mutation",
        label: `mutation targeting protected path (${protHit.target} via ${protHit.detail})`,
        forceAsk: true,
        protected: true,
        blockHeadless: true,
        truncated,
        binaryReason: `protected path (${protHit.target}, ${protHit.detail}) — never auto-granted`,
      }
    }

    // Scan outer command (with non-executable quoted data heredocs stripped, so saving a script to /tmp
    // does not false-trigger on literal words inside the saved file), PLUS all executable nested scripts.
    const { outer: outerForRules, execBodies: execBodiesForRules } = stripHeredocBodies(cmd)
    const allHits = matchAllBashRules(outerForRules, policy)
    const seenLabels = new Set(allHits.map((h) => h.rule.label))

    // Preserve `inline interpreter deletion` when an inline interpreter reads code from a heredoc (`python3 - <<'EOF'`)
    if (
      !seenLabels.has("inline interpreter deletion") &&
      execBodiesForRules.length > 0 &&
      INLINE_INTERP_CALL_PAT.test(outerForRules) &&
      execBodiesForRules.some((b) => INLINE_INTERP_DELETION_PAT.test(b))
    ) {
      const interpRule = BASH_RISK_RULES.find((r) => r.label === "inline interpreter deletion")
      if (interpRule) {
        seenLabels.add(interpRule.label)
        allHits.push({ rule: interpRule, offset: findMatchOffset(INLINE_INTERP_CALL_PAT, outerForRules) })
      }
    }

    // Also inspect remote SSH command strings, `bash -c`/`sh -c`, executable heredoc bodies, and command substitutions
    // so quoted commands like `ssh user@prod-host 'rm -rf ...'` cannot hide destructive inner rules behind a single SSH grant.
    const nestedScripts = collectNestedExecutableScripts(cmd)
    for (const nested of nestedScripts) {
      for (const h of matchAllBashRules(nested, policy)) {
        if (!seenLabels.has(h.rule.label)) {
          seenLabels.add(h.rule.label)
          allHits.push({ rule: h.rule, offset: -1 })
        }
      }
    }

    // Also inspect inline interpreter shell/subprocess argv calls
    const interpScanText = execBodiesForRules.length > 0 ? `${outerForRules}\n${execBodiesForRules.join("\n")}` : outerForRules
    if (INLINE_INTERP_CALL_PAT.test(interpScanText) && EVAL_SHELL_CALL_PAT.test(interpScanText)) {
      const shellStrings = extractShellStringsFromCode(interpScanText)
      if (shellStrings) {
        const innerHits = matchAllBashRules(shellStrings, policy)
        const callOff = findMatchOffset(INLINE_INTERP_CALL_PAT, interpScanText)
        for (const h of innerHits) {
          allHits.push({
            rule: { ...h.rule, id: `inline-${h.rule.id}`, label: `inline interpreter shell: ${h.rule.label}` },
            offset: callOff >= 0 ? callOff : -1,
          })
        }
      }
    }

    const matched = pickPrimaryMatch(allHits)
    if (matched) {
      const anyProtected = allHits.some((h) => h.rule.protected)
      // Inspect BOTH outer and nested executable scripts using one unified remote-invocation list
      const allRemoteInvocations = [
        ...listRemoteInvocations(joined),
        ...nestedScripts.flatMap((ns) => listRemoteInvocations(ns)),
      ]
      const hasUncertainRemoteRouting = allRemoteInvocations.some(isUnscopableRemoteInvocation)
      const anyForceAsk = allHits.some((h) => h.rule.forceAsk) || hasUncertainRemoteRouting
      const distinctLabels = new Set(allHits.map((h) => h.rule.label))
      const isReadonlySsh =
        distinctLabels.size === 1 &&
        matched.rule.label === "remote SSH/SCP/SFTP" &&
        !anyProtected &&
        !anyForceAsk &&
        !truncated &&
        isVerifiedReadOnlySshCommand(cmd)
      if (isReadonlySsh && !isProtectedPath(effectiveCwd, cwd, policy)) {
        return { risky: false }
      }
      const rawBlockHeadless = Boolean(allHits.some((h) => h.rule.blockHeadless) || truncated || policy.profileName === "strict")
      const blockHeadless = anyProtected || truncated ? true : isReadonlySsh ? false : policy.profile.blockHeadlessNonProtected && rawBlockHeadless

      // Only allow scoped grants when a single non-protected, non-truncated rule matched and parsed cleanly
      let grantCandidate: GrantCandidate | undefined
      let requiredGrants: GrantCandidate[] | undefined
      let binaryReason: string | undefined
      if (!anyProtected && !anyForceAsk && !truncated && distinctLabels.size === 1) {
        const scopes = deriveBashGrantScopes(matched.rule.label, joined, allRemoteInvocations, nestedScripts)
        if (scopes && scopes.length === 1) {
          grantCandidate = {
            workspace: effectiveWsReal,
            tool: "bash",
            scopeId: scopes[0].scopeId,
            label: `${scopes[0].shortLabel} in ${effectiveWsName}`,
          }
        } else if (scopes && scopes.length > 1) {
          requiredGrants = scopes.map((s) => ({
            workspace: effectiveWsReal,
            tool: "bash",
            scopeId: s.scopeId,
            label: `${s.shortLabel} in ${effectiveWsName}`,
          }))
        } else {
          binaryReason =
            matched.rule.label === "remote SSH/SCP/SFTP"
              ? `unresolved remote target (${matched.rule.label})`
              : `multiple actions cannot be represented as one narrow grant (${matched.rule.label})`
        }
      } else if (anyProtected) {
        binaryReason = `protected destructive rule (${matched.rule.label}) — never auto-granted`
      } else if (truncated) {
        binaryReason = `command exceeds ${MAX_INPUT_CHARS} chars — full review required`
      } else if (distinctLabels.size > 1) {
        binaryReason = `multiple risk rules matched (${[...distinctLabels].join(" + ")})`
      } else if (anyForceAsk) {
        binaryReason = `forced one-time review (${matched.rule.label})`
      }

      return {
        risky: true,
        ruleId: matched.rule.id,
        label: truncated ? `${matched.rule.label} (long command — full review required)` : matched.rule.label,
        forceAsk: Boolean(anyForceAsk || truncated),
        protected: anyProtected,
        blockHeadless,
        truncated,
        matchOffset: matched.offset >= 0 ? matched.offset : undefined,
        binaryReason,
        grantCandidate,
        requiredGrants,
      }
    }
    return { risky: false }
  }

  // 3. Eval tool (Python / JS): only flag protected mutations, actual deletions, destructive SQL, or shell calls containing destructive commands
  if (toolName === "eval") {
    const code = stringifyToolInput(toolName, input, effectiveCwd)
    const evalTruncated = code.length > MAX_INPUT_CHARS
    let protectedTarget: string | null = null

    // 3a. Shell / subprocess calls inside eval: inspect extracted shell strings via the target-aware bash protected scanner
    // so read-only `subprocess.run(["git", "log"])` in a protected repo passes while `subprocess.run(["rm", "/boot/x"])` hard-locks.
    if (EVAL_SHELL_CALL_PAT.test(code)) {
      const shellStrings = extractShellStringsFromCode(code)
      const shellProt = shellStrings ? findProtectedMutationInScript(shellStrings, new Map(), effectiveCwd, false) : null
      if (shellProt) {
        protectedTarget = shellProt.target
      }
    }

    // 3b. Direct filesystem mutations inside eval
    if (!protectedTarget && EVAL_FS_MUTATES_PAT.test(code)) {
      const directHit = classifyProtectedToken(code, policy)
      const isTargetScopedToken =
        directHit === "/etc/" ||
        directHit === "/System/" ||
        (directHit !== null && policy.extraProtected.some((ep) => ep.label === directHit))
      const cwdIsProtected = isProtectedPath(effectiveCwd, effectiveCwd, policy)
      let sawLiteralFsArg = false
      if (directHit && !isTargetScopedToken) {
        // Always hard-block direct FS mutations mentioning ~/.omp, safety-judge, ~/.ssh, ~/.gnupg, ~/.aws, .git/hooks, .git/config, strict creds
        protectedTarget = directHit
      } else {
        // For /etc/, /System/, extraProtectedPaths, symlinks, and protected-cwd relative paths, check concrete FS mutation arguments.
        // Match first (path) argument for sawLiteralFsArg so a literal data payload (`fs.writeFileSync(varPath, 'hello')`) never masks an unresolved destination,
        // and separately inspect second-argument destinations of 2-path mutators (`rename`/`replace`/`move`/`copy*`/`symlink`/`link`).
        const fsFirstArgRe =
          /(?:(?<![.\w$])write\s*\(\s*[rfb]?['"`]([^'"`\n]+)['"`]|\bopen\s*\(\s*[rfb]?['"`]([^'"`\n]+)['"`]\s*,\s*(?:mode\s*=\s*)?['"][rbtU]*[wax+][rwxabt+U]*['"]|\b(?:Path|writeFile(?:Sync)?|appendFile(?:Sync)?|rmSync|unlinkSync|rmdirSync|renameSync|copyFile(?:Sync)?|chmodSync|chownSync|truncateSync|mkdirSync|symlinkSync|linkSync|openSync|createWriteStream)\s*\(\s*[rfb]?['"`]([^'"`\n]+)['"`]|\b(?:os\.(?:remove|unlink|rmdir|removedirs|rename|replace|chmod|chown|symlink|link|truncate|mkdir|makedirs)|shutil\.(?:rmtree|move|copy(?:2|file|tree|mode|stat)?|chown|make_archive|unpack_archive)|fs(?:\.promises)?\.(?:rm|unlink|rmdir|write|append|rename|copy|chmod|chown|truncate|mkdir|symlink|link|open(?:Sync)?|createWriteStream)[A-Za-z_]*|Bun\.write|Deno\.(?:write(?:TextFile|File)?(?:Sync)?|remove(?:Sync)?|mkdir(?:Sync)?))\s*\(\s*[rfb]?['"`]([^'"`\n]+)['"`])/gi
        for (const m of code.matchAll(fsFirstArgRe)) {
          const argPath = (m[1] ?? m[2] ?? m[3] ?? m[4] ?? "").trim()
          if (!argPath) continue
          sawLiteralFsArg = true
          if (isProtectedPath(argPath, effectiveCwd, policy) || classifyProtectedToken(argPath, policy) !== null) {
            protectedTarget = classifyProtectedToken(argPath, policy) ?? argPath
            break
          }
        }
        if (!protectedTarget) {
          const fsDestArgRe =
            /\b(?:os\.(?:rename|replace|symlink|link)|shutil\.(?:move|copy(?:2|file|tree|mode|stat)?)|fs(?:\.promises)?\.(?:rename|copy|symlink|link)[A-Za-z_]*|renameSync|copyFile(?:Sync)?|symlinkSync|linkSync)\s*\([^,\n)]+,\s*[rfb]?['"`]([^'"`\n]+)['"`]/gi
          for (const m of code.matchAll(fsDestArgRe)) {
            const destPath = (m[1] ?? "").trim()
            if (destPath && (isProtectedPath(destPath, effectiveCwd, policy) || classifyProtectedToken(destPath, policy) !== null)) {
              protectedTarget = classifyProtectedToken(destPath, policy) ?? destPath
              break
            }
          }
        }
      }
      // Fail closed when a direct FS write has no statically resolved path literal AND protected-path evidence is present
      // (e.g. `p = '/System/x'; open(p, 'w')` or `p = 'evil.ts'; open(p, 'w')` inside a protected working directory).
      if (!protectedTarget && !sawLiteralFsArg) {
        if (directHit) {
          protectedTarget = directHit
        } else if (cwdIsProtected) {
          protectedTarget = classifyProtectedToken(effectiveCwd, policy) ?? effectiveCwd
        }
      }
      if (!protectedTarget && !cwdIsProtected) {
        // Resolve local relative/symlink path literals (e.g. `const p = "harmless_link"; fs.writeFileSync(p, "x")` -> `/etc/hosts`)
        // without re-flagging exempted `/etc/`, `/System/`, or custom fixture strings, and without treating bare strings in a
        // protected working directory (like `'git'`) as mutated file paths.
        for (const lit of extractShellStringsFromCode(code).split(/\r?\n/)) {
          const trimmedLit = lit.trim()
          if (!trimmedLit || /[\s$*?;|&<>`]/.test(trimmedLit)) continue
          const litTok = classifyProtectedToken(trimmedLit, policy)
          if (
            litTok === "/etc/" ||
            litTok === "/System/" ||
            (litTok !== null && policy.extraProtected.some((ep) => ep.label === litTok))
          ) {
            continue
          }
          if (isProtectedPath(trimmedLit, effectiveCwd, policy)) {
            const real = resolveRealTarget(trimmedLit, effectiveCwd)
            protectedTarget = classifyProtectedToken(real, policy) ?? real
            break
          }
        }
      }
    }

    if (protectedTarget) {
      return {
        risky: true,
        ruleId: "eval-protected-path",
        label: `eval mutating protected path (${protectedTarget})`,
        forceAsk: true,
        protected: true,
        blockHeadless: true,
        truncated: evalTruncated,
        binaryReason: `protected path (${protectedTarget}) — never auto-granted`,
      }
    }
    const allHits: RuleMatch[] = []
    for (const rule of EVAL_DIRECT_RISK_RULES) {
      const off = findMatchOffset(rule.pattern, code)
      if (off >= 0) allHits.push({ rule, offset: off })
    }
    if (EVAL_SHELL_CALL_PAT.test(code)) {
      const shellStrings = extractShellStringsFromCode(code)
      const innerHits = shellStrings ? matchAllBashRules(shellStrings, policy) : []
      if (shellStrings) {
        const seenEvalLabels = new Set(innerHits.map((h) => h.rule.label))
        for (const nested of collectNestedExecutableScripts(shellStrings)) {
          for (const h of matchAllBashRules(nested, policy)) {
            if (!seenEvalLabels.has(h.rule.label)) {
              seenEvalLabels.add(h.rule.label)
              innerHits.push(h)
            }
          }
        }
      }
      const callOff = findMatchOffset(EVAL_SHELL_CALL_PAT, code)
      for (const h of innerHits) {
        allHits.push({
          rule: {
            id: `eval-${h.rule.id}`,
            label: `eval shell: ${h.rule.label}`,
            pattern: h.rule.pattern,
            forceAsk: h.rule.forceAsk,
            protected: h.rule.protected,
            blockHeadless: h.rule.blockHeadless,
          },
          offset: callOff >= 0 ? callOff : h.offset,
        })
      }
    }
    const matched = pickPrimaryMatch(allHits)
    if (matched) {
      const truncated = code.length > MAX_INPUT_CHARS
      const anyProtected = allHits.some((h) => h.rule.protected)
      const anyForceAsk = allHits.some((h) => h.rule.forceAsk)
      const distinctLabels = new Set(allHits.map((h) => h.rule.label))
      let grantCandidate: GrantCandidate | undefined
      let binaryReason: string | undefined
      if (!anyProtected && !anyForceAsk && !truncated && distinctLabels.size === 1) {
        grantCandidate = {
          workspace: wsReal,
          tool: "eval",
          scopeId: `eval:${matched.rule.label}`,
          label: `${matched.rule.label} in ${wsName}`,
        }
      } else if (anyProtected) {
        binaryReason = `protected destructive rule (${matched.rule.label}) — never auto-granted`
      } else if (truncated) {
        binaryReason = `eval exceeds ${MAX_INPUT_CHARS} chars — full review required`
      } else if (distinctLabels.size > 1) {
        binaryReason = `multiple risk rules matched (${[...distinctLabels].join(" + ")})`
      } else if (anyForceAsk) {
        binaryReason = `forced one-time review (${matched.rule.label})`
      }
      const rawBlock = Boolean(allHits.some((h) => h.rule.blockHeadless) || truncated || policy.profileName === "strict")
      return {
        risky: true,
        ruleId: matched.rule.id,
        label: truncated ? `${matched.rule.label} (long eval — full review required)` : matched.rule.label,
        forceAsk: Boolean(anyForceAsk || truncated),
        protected: anyProtected,
        blockHeadless: anyProtected || truncated ? true : policy.profile.blockHeadlessNonProtected && rawBlock,
        truncated,
        matchOffset: matched.offset >= 0 ? matched.offset : undefined,
        binaryReason,
        grantCandidate,
      }
    }
    return { risky: false }
  }

  // 4. Non-trusted MCP & unknown mutating tools
  if (toolName.startsWith("mcp__")) {
    const opFields = ["action", "method", "operation", "op", "command", "verb", "mode"]
      .map((k) => input[k])
      .filter((v): v is string => typeof v === "string")
      .join(" ")
    if (EXTERNAL_MUTATING_VERB_PAT.test(toolName) || (opFields && EXTERNAL_MUTATING_VERB_PAT.test(opFields))) {
      const serialized = stringifyToolInput(toolName, input, effectiveCwd)
      const truncated = serialized.length > MAX_INPUT_CHARS
      const opTag = opFields ? opFields.trim().slice(0, 32) : "call"
      return {
        risky: true,
        ruleId: "mutating-mcp",
        label: `mutating MCP call (${toolName})`,
        forceAsk: truncated,
        blockHeadless: truncated || policy.profile.blockHeadlessNonProtected,
        truncated,
        grantCandidate: truncated
          ? undefined
          : {
              workspace: wsReal,
              tool: toolName,
              scopeId: `mcp:${toolName}:${opTag}`,
              label: `${toolName} (${opTag}) in ${wsName}`,
            },
      }
    }
    return { risky: false }
  }

  if (EXTERNAL_MUTATING_VERB_PAT.test(toolName)) {
    const serialized = stringifyToolInput(toolName, input, effectiveCwd)
    const truncated = serialized.length > MAX_INPUT_CHARS
    return {
      risky: true,
      ruleId: "mutating-tool",
      label: `mutating tool (${toolName})`,
      forceAsk: truncated,
      blockHeadless: truncated || policy.profile.blockHeadlessNonProtected,
      truncated,
      grantCandidate: truncated
        ? undefined
        : {
            workspace: wsReal,
            tool: toolName,
            scopeId: `tool:${toolName}`,
            label: `${toolName} in ${wsName}`,
          },
    }
  }

  return { risky: false }
}
