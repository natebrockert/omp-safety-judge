# Architecture & Security Invariants

`omp-safety-judge` is an **intent-aware approval assistant** for trusted OMP sessions. It uses deterministic static checks to handle routine calls and hard locks without a model, and calls a judge model only on genuinely ambiguous or risky operations.

---

## Decision Pipeline (`tool_call`)

```text
tool_call(event, ctx)
  │
  ├─► 1. Trusted tools (read, grep, ls, ... + trustedToolPrefixes)
  │       └─► FAST-ALLOW (no model call)
  │
  ├─► 2. Tool-specific classification (src/rules.ts)
  │       • github / gitlab / manage_skill: dispatched before generic trusted prefixes (and
  │         reserved against `trustedToolPrefixes`). Read-only `github`/`gitlab` queries
  │         fast-allow; `pr_checkout`/`mr_checkout` hard-lock (mutate `.git/config`);
  │         force pushes (`force`/`forceWithLease`) use a dedicated scope distinct from ordinary
  │         pushes; `manage_skill` deletes stay judged in all profiles and reject traversal names.
  │       • lsp: read-only actions (`hover`, `references`, `capabilities`, `code_actions` listing,
  │         `apply: false` previews) fast-allow; protected or non-file URI targets (including
  │         `rename_file` destinations) hard-lock; known in-workspace mutating actions (`rename`,
  │         `rename_file`, `code_actions` with `apply: true`, `format`) scale monotonically across
  │         profiles (`relaxed` fast-allow → `balanced` judged + per-action grant → `strict`
  │         one-time binary review); outside-workspace, untargeted, or opaque `request` calls
  │         never share reusable grants (`balanced`/`strict` force one-time review).
  │       • write / edit / ast_edit: extract canonical targets (raw keys, `@@:open` sloppy
  │         headers, `*** Edit/Update/Add/Delete File:` & `Move to:` patch headers, `¶` / `[path]`
  │         hashline headers, `MV` destinations, `file://` URLs; fail closed on bare/wildcard
  │         `@@:open all`). Protected paths (including active `--config`/`PI_CONFIG_FILES` overlays)
  │         always hard-lock first; recognized OMP virtual URIs on `write` (`agent://`
  │         coordination/peer/control, `proc://` kill/mode/stdin) follow profile rules while
  │         unrecognized or sensitive schemes (`cfg://`, `omp://`, `memory://`, `security://`,
  │         `ssh://`, etc.) require one-time review; edit deletion checked BEFORE outside-workspace
  │         write. Confirmation cards include redacted edit/patch summaries (and unrecognized-input
  │         keys/excerpts when path extraction fails).
  │       • bash:
  │           (a) Local read-only fast-path (when no custom rule matches and cwd is not protected):
  │               simple single read-only command or verified read-only pipeline (`uniq` allowed only
  │               with <= 1 positional arg) → FAST-ALLOW.
  │           (b) Protected-path mutation check (src/protected.ts):
  │               protected cwd mutation OR target-aware script scan (sequential `cd`, variable taint,
  │               symlinks, redirects, `cp`/`scp`/`rsync`/`tar`/`dd`/`uniq`, nested `ssh`/`bash -c`/
  │               `eval`/heredocs/here-strings/`$(...)`/`<(...)`/`>(...)`/shell-piped stdin) → HARD-LOCK.
  │           (c) Active profile + custom Bash risk rules via quote-aware segment & pipeline
  │               matching across outer script, nested executable scripts, and inline interpreter
  │               shell strings (preventing false positives from prose in quoted args while catching
  │               obfuscated binaries, grouped subshells, and piped shell sinks). Verified read-only
  │               SSH inspection pipelines (when cwd is not protected) → FAST-ALLOW.
  │       • eval: protected mutation scan (with `/etc/` and custom-path fixture-string safeguard) →
  │         HARD-LOCK; direct delete/SQL rules and nested shell string rules → judged.
  │       • mcp__* / other external tools: mutating verb match → judged.
  │
  ├─► 3. Mode check
  │       • If `mode === "off"` and NOT `check.protected` → FAST-ALLOW.
  │       • Protected floor stays enforced in `enforce`, `shadow`, AND `off`.
  │
  ├─► 4. Scoped grant lookup (non-protected, non-truncated, valid config only)
  │       • Matches turn → 15m timed → persistent (`always`, ignored in `strict`) across
  │         workspace and eligible linked git worktrees.
  │       • All required scopes must match (e.g. every host in a multi-host SSH/SCP call).
  │
  ├─► 5. Headless policy block
  │       • If no interactive UI and (`blockHeadless` or broken config) and not non-protected shadow
  │         → BLOCK immediately (no model call).
  │
  ├─► 6. Judge model (src/judge.ts) — skipped when `forceAsk` or broken config
  │       • Stage 1: human `current_user_request`, prior user messages, confirmed proposal
  │         (unqualified short human confirmations only), recent agent actions, verified local
  │         `session_created_artifacts`, workspace roots (`--add-dir` / `workspace.additionalDirectories`),
  │         redacted tool input, and (for subagents only) untrusted `delegated_task_untrusted`.
  │         Excludes assistant reasoning.
  │       • Stage 2 (runs ONLY when Stage 1 returns `allow` >= threshold AND substantive
  │         current-turn `agent_thinking` exists — provider heading-only summary stubs are skipped):
  │         veto-only coherence check. Can convert `allow` → `ask`, never `ask` → `allow`.
  │         Audit log records `extVersion`, `stage` (`1` or `2`), and `stage2Veto`.
  │
  └─► 7. Interactive confirmation (src/ui.ts) — or `shadow` log/toast for non-protected calls
          • Protected, `forceAsk`, truncated, multi-rule, or non-representable compound calls
            → strict binary Yes/No confirm.
          • Single narrow grantable scope → 5-option picker (`Allow once` / `this turn` /
            `15 min` / `Always allow` [omitted in `strict`] / `Deny`).
```

---

## Module Layout (`src/`)

15 small, acyclic ES modules loaded directly by OMP via `package.json → omp.extensions`:

| Module | Responsibility |
| --- | --- |
| `src/types.ts` | Shared interfaces, constants, OMP agent-dir resolution (`PI_CODING_AGENT_DIR` / `PI_CONFIG_DIR` / `OMP_PROFILE`), self-extension package-root detection |
| `src/redact.ts` | Best-effort secret redaction (tokens, JWTs, PEMs, auth headers, URL creds, balanced `$(...)` assignments) and contextual head/tail clipping |
| `src/profiles.ts` | Built-in `relaxed` / `balanced` / `strict` specs, immutable protected patterns, Bash/Eval risk rules, and Stage 1 / Stage 2 / reason-tag questions |
| `src/audit.ts` | `0600` JSONL audit logger with 5 MB rotation and `/safety-judge recent` formatter |
| `src/paths.ts` | Lexical & symlink-resolved paths, full agent-dir immutable floor, git worktree discovery (only when cwd is a repo root), and target path extraction (`write`/`edit`/hashline/`file://`) |
| `src/config.ts` | Transactional `safety-judge.json` validator, literal-prefix vs explicit `re:` protected path compiler, ReDoS heuristic check, diff formatter, atomic `0600` saver |
| `src/shell.ts` | Quote-, heredoc-, and substitution-aware shell tokenizer, statement/pipeline splitter, wrapper skipper, and nested-script extractor |
| `src/readonly.ts` | Verified read-only command & pipeline classifier (`uniq`/`date`/`hostname`/`sed`/`awk`/`curl`/`git`/custom bins) and SSH/SCP/SFTP invocation parser |
| `src/protected.ts` | Target-aware protected-path mutation scanner with sequential `cd`, variable taint, and symlink resolution |
| `src/rules.ts` | Rule matcher, `lsp`/file/bash/eval/MCP risk assessment, and narrow grant-scope derivation |
| `src/grants.ts` | Turn, 15-minute timed, and fail-closed lockfile-serialized persistent grants (`0600`), policy-generation invalidation, revocation |
| `src/ownership.ts` | Local `tool_result`-verified file/folder ownership tracking (`!existsSync` before + `toolCallId` + `isError: false` + `existsSync` after) and current-turn user/thinking context builder |
| `src/judge.ts` | `config.yml` YAML role reader (`modelRoles.judge` + `retry.fallbackChains.judge`), `@oh-my-pi/pi-ai/judgment` adapter, shared probabilistic evaluator, loopback fallback, `localOnly` enforcement |
| `src/ui.ts` | Deterministic plain-English confirmation summaries, serialized confirm queue, binary and scoped-grant pickers |
| `src/index.ts` | Extension entrypoint: hooks (`before_agent_start`, `tool_call`, `tool_result`, `session_start`, `session_switch`, `session_clear`) and `/safety-judge` slash commands |

---

## Core Design Invariants

1. **Literal host import for OMP compatibility:** `src/judge.ts` imports `"@oh-my-pi/pi-ai/judgment"` with a literal string specifier so OMP's bundled-module rewriter intercepts it cleanly and resolves native judgment models at runtime.
2. **Fail-closed on errors and broken config:** Transport errors, missing probabilities, invalid responses, internal exceptions, headless `ask` outcomes, and cold-start broken configs all fail closed to `ask` / block.
3. **Asymmetric 2-stage veto:** Untrusted assistant reasoning (`agent_thinking`) is never passed to Stage 1; it is inspected only in Stage 2 after Stage 1 approves, and can only veto `allow` → `ask`.
4. **Honest ownership tracking & evidence vs. authorization:** Local files/dirs created via `write`, `bash`, or literal `eval` creation calls are added to `session_created_artifacts` only when a `toolCallId` is present, the path did not exist before execution, `tool_result` reports `isError: false`, and the path exists on disk afterward. Same-command text guesses, unverified remote paths, and agent prose claims are never treated as verified ownership, and subagent `delegated_task_untrusted` prompts never substitute for human authorization.
5. **Clean session boundaries:** `session_start`, `session_switch`, and `session_clear` reset `mode` to `enforce`, clear any session profile override, clear in-memory turn/timed grants, and reset ownership tracking.
6. **Serialized persistent grant writes:** Persistent `safety-judge-grants.json` updates acquire a lockfile, reread current disk state, and atomically rename (`0600`) so overlapping OMP sessions do not silently overwrite each other's grants or revocations.
