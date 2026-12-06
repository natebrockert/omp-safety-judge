// Risk rule matching, grant scope derivation, and tool_call risk assessment.
import { basename, dirname } from "node:path"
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
  stripHeredocBodies,
  stringifyToolInput,
} from "./shell.ts"
import { extractTargetPaths, hasNonFileUriScheme, matchesSelfExt, resolveRealTarget } from "./paths.ts"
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
} from "./types.ts"

function isUnscopableRemoteInvocation(inv: ReturnType<typeof listRemoteInvocations>[number]): boolean {
  return Boolean(inv.hasUnsafeOption || !inv.dest || /[\s$`]/.test(inv.dest))
}

export function deriveBashGrantScopes(
  ruleLabel: string,
  joinedCmd: string,
  remoteInvocations: ReturnType<typeof listRemoteInvocations> = listRemoteInvocations(joinedCmd),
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
    for (const m of joinedCmd.matchAll(/\b(rm|rmi|prune|stop|kill|down|restart|up|pull|run)\b/g)) {
      if (m[1]) verbs.add(m[1])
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
  const activeRules = [
    ...BASH_RISK_RULES.filter((r) => isRuleActiveForProfile(r, policy.profileName)),
    ...policy.extraRiskRules,
  ]
  for (const rule of activeRules) {
    const o1 = findMatchOffset(rule.pattern, joined)
    const o2 = o1 >= 0 ? o1 : findMatchOffset(rule.pattern, dequoted)
    if (o2 >= 0) {
      hits.push({ rule, offset: o2 })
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
  "status",
  "servers",
  "list",
  "inspect",
  "reload",
])

export function assessToolCall(
  toolName: string,
  input: Record<string, unknown>,
  cwd: string,
  effectiveCwd: string,
  policy = getActivePolicy(),
): RiskAssessment {
  if (isTrustedTool(toolName, policy)) return { risky: false }
  const wsReal = resolveRealTarget(cwd, cwd)
  const wsName = basename(wsReal) || wsReal

  // 0. LSP tool: allow read-only inspection actions, gate workspace-mutating actions (`rename`, `code_action`, `format`, etc.)
  if (toolName === "lsp") {
    const rawAction = typeof input.action === "string" ? input.action.trim() : ""
    const action = rawAction.toLowerCase()
    if (action && READONLY_LSP_ACTIONS.has(action)) {
      return { risky: false }
    }
    for (const p of extractTargetPaths(input)) {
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
    return {
      risky: true,
      ruleId: "lsp-workspace-edit",
      label: `lsp workspace edit (${rawAction || "unknown"})`,
      forceAsk: true,
      blockHeadless: policy.profile.blockHeadlessNonProtected,
      binaryReason: "LSP workspace edits can modify multiple files — one-time review",
    }
  }

  // 1. File-editing tools: write, edit (single & multi-file paths), ast_edit
  if (toolName === "write" || toolName === "edit" || toolName === "ast_edit") {
    const paths = extractTargetPaths(input)
    const rawPatch = typeof input.input === "string" ? input.input : ""
    if (paths.length === 0) {
      if (rawPatch && (PROTECTED_TEXT_PAT.test(rawPatch) || classifyProtectedToken(rawPatch, policy) !== null)) {
        return { risky: true, ruleId: "protected-edit-patch", label: "protected path in edit patch", forceAsk: true, protected: true, blockHeadless: true }
      }
      return { risky: true, ruleId: "edit-missing-path", label: `${toolName} missing recognized path`, forceAsk: true, protected: true, blockHeadless: true }
    }
    // Always check EVERY target against the immutable/custom protected floor BEFORE any non-protected URI fallback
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
    for (const p of paths) {
      if (hasNonFileUriScheme(p)) {
        return {
          risky: true,
          ruleId: "unresolved-write-uri",
          label: `unresolved write target (${p})`,
          forceAsk: true,
          blockHeadless: true,
          binaryReason: "unresolved URI write target — one-time review",
        }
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
    for (const p of paths) {
      if (!isInsideWorkspaceOrTemp(p, cwd, policy)) {
        if (!firstOutside) firstOutside = p
        outsideDirs.add(dirname(resolveRealTarget(p, cwd)))
      }
    }
    // Check destructive file deletion BEFORE outside-workspace writes so a write grant can never silently authorize deletion
    const patchBody = rawPatch || (typeof input._input === "string" ? input._input : "")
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
      Boolean(patchBody && (/^\*{3}\s+Delete File:/m.test(patchBody) || /^\s*REM\s*$/m.test(patchBody)))
    if (isEditDelete) {
      if (outsideDirs.size > 0) {
        return {
          risky: true,
          ruleId: "edit-file-delete",
          label: `edit file deletion outside workspace (${firstOutside})`,
          blockHeadless: true,
          binaryReason: "file deletion outside workspace — one-time review",
        }
      }
      return {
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
    if (outsideDirs.size > 0 && policy.profile.judgeOutsideWorkspaceWrites) {
      const onlyDir = outsideDirs.size === 1 ? [...outsideDirs][0] : undefined
      return {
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
    return { risky: false }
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
        const scopes = deriveBashGrantScopes(matched.rule.label, joined, allRemoteInvocations)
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
          /(?:\bopen\s*\(\s*[rfb]?['"`]([^'"`\n]+)['"`]\s*,\s*(?:mode\s*=\s*)?['"][rbtU]*[wax+][rwxabt+U]*['"]|\b(?:Path|writeFile(?:Sync)?|appendFile(?:Sync)?|rmSync|unlinkSync|rmdirSync|renameSync|copyFile(?:Sync)?|chmodSync|chownSync|truncateSync|mkdirSync|symlinkSync|linkSync|openSync|createWriteStream)\s*\(\s*[rfb]?['"`]([^'"`\n]+)['"`]|\b(?:os\.(?:remove|unlink|rmdir|removedirs|rename|replace|chmod|chown|symlink|link|truncate|mkdir|makedirs)|shutil\.(?:rmtree|move|copy(?:2|file|tree|mode|stat)?|chown|make_archive|unpack_archive)|fs(?:\.promises)?\.(?:rm|unlink|rmdir|write|append|rename|copy|chmod|chown|truncate|mkdir|symlink|link|open(?:Sync)?|createWriteStream)[A-Za-z_]*|Bun\.write|Deno\.(?:write(?:TextFile|File)?(?:Sync)?|remove(?:Sync)?|mkdir(?:Sync)?))\s*\(\s*[rfb]?['"`]([^'"`\n]+)['"`])/gi
        for (const m of code.matchAll(fsFirstArgRe)) {
          const argPath = (m[1] ?? m[2] ?? m[3] ?? "").trim()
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
