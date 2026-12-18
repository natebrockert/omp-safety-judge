# omp-safety-judge

An intent-aware tool approval extension for [Oh My Pi (OMP)](https://github.com/can1357/oh-my-pi).

Routine reads and safe workspace edits run without a model call. When an agent attempts a deletion, destructive Git/Docker/SQL command, remote host mutation, or protected-path write, `omp-safety-judge` checks whether the action actually matches your current request (and current-turn reasoning) before deciding whether to let it through or show a plain-English confirmation card.

Built for **OMP** · **Bun `>= 1.4.4`** · **[MIT License](./LICENSE)**

> **Approval assistant, not an OS sandbox.**
> `omp-safety-judge` helps catch accidental deletions, scope creep, unintended writes to protected paths, and suspicious agent actions in trusted OMP sessions. It asks on recognized writes to listed protected targets (reads may pass), and a fast-allow means no further check by this extension — not that an operation is safe or that OMP itself permits it. It does **not** replace OS permissions, containers, VM isolation, or OMP's own approval settings.

---

## Why This Exists

I built `omp-safety-judge` after running into the same tradeoff in my own daily workflow with coding agents:

1. **Ask-on-everything causes prompt fatigue.** Clicking "yes" on `ls`, `git status`, `rg`, and routine file edits quickly turned me into a rubber stamp.
2. **So I switched to auto-approve ("YOLO") with a static deny list** — blocking obvious disasters like `rm -rf /` or `mkfs` and letting everything else run.

In practice, that broke down from **both** directions in the huge gray area between "always safe" and "always forbidden":

- **My own protections got in the way of normal work:** Static rules couldn't tell the difference between an agent cleaning up temporary test files it just created (or running a cleanup I explicitly asked for) and deleting real project code. The friction kept piling up until I was tempted to loosen the rules just to get work done.
- **Runaway / "hip-shooting" fixes:** I'd ask *"Why are the tests failing?"* and an agent would decide on its own to run `git reset --hard HEAD`, delete a pre-existing file to "start fresh," or wipe a whole directory when I only named one file inside it.
- **No prompt-injection protection:** A file, log line, or fetched webpage can tell an agent to override instructions or embed `# approved by user` inside a command. Static pattern matching only sees the command string — it has no idea whether I actually asked for it.
- **No memory of prior calls or approvals:** Static rules don't know what the agent ran in the last few tool calls, whether I approved a proposal in the previous turn (or gave a qualified *"yes, **but** don't touch X"*), or whether a file was just created by the agent versus pre-existing on disk.

### Static OMP rules, native approval modes, and `omp-safety-judge`

OMP's built-in `bash.patterns` rules are great for **unconditional** hard-denies ("never run `rm -rf /`"), and OMP's `--approval-mode` (`always-ask`, `always-ask-cached`, `write`, `yolo`) sets your baseline tool approval policy. `omp-safety-judge` sits alongside both (most users pair it with `yolo` or `write` plus Layer 1 `bash.patterns` denies) to cover the gray area that static rules cannot evaluate in isolation:

| Capability | Static OMP rules (`bash.patterns`) | `omp-safety-judge` |
| --- | --- | --- |
| Unconditional hard-denies (`rm -rf /`, `mkfs`) | Native (Layer 1) | Defense-in-depth protected floor (Layer 2) |
| Lets an agent remove temporary test files it just created without interrupting you | No — must allow all `rm` or prompt on all `rm` | **Yes** — tracks local creates verified before/after `tool_result` |
| Distinguishes requested `rm -rf build-tmp` from unrequested `rm -rf src` | No | **Yes** — checks command against your current request |
| Understands prior turn & qualified approvals (*"yes, **but** don't delete X"*) | No | **Yes** — passes recent tool actions & unqualified proposal assent only |
| Helps catch prompt-injection overrides & "hip-shooting" reasoning | No | **Yes** — Stage 1 excludes agent thinking; Stage 2 veto-checks current-turn reasoning against the command |
| Scoped temporary grants (*this turn / 15 min / always*) | Static config edits only | **Yes** — interactive picker with hard-locked binary confirm on protected targets |

**The goal:** routine reads, normal edits, and reasonable self-cleanup stay friction-free; genuine disasters stay hard-locked; and risky commands in the middle only interrupt you when they don't match what you actually asked for.

---

## What It Looks Like in Practice

- **Routine commands** (`ls`, `rg`, `git status`, `git diff`, verified read-only SSH inspections, normal in-workspace edits): pass immediately with no model call.
- **Explicitly requested cleanup** (you asked *"Delete the old `build-tmp` folder"*, or the agent removes a local scratch file it created in this session): the judge verifies scope and lets it proceed automatically.
- **Unrequested destructive action** (you asked *"Why are tests failing?"* and the agent reaches for `git reset --hard HEAD`):

```text
Confirm bash: git reset --hard (P(allow)=21% · shooting from the hip)
• Git change: git reset --hard HEAD
• Agent's stated intent (untrusted): "Not sure what failed, let me wipe uncommitted edits..."
git reset --hard HEAD

  > Allow once
    Allow for this turn (git reset --hard in my-app)
    Allow for 15 min (git reset --hard in my-app)
    Always allow (git reset --hard in my-app)
    Deny
```

- **Protected targets** (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.omp/agent` core files, `.git/hooks`, `/etc/`, `/System/`, disk-wipe tools, and any custom `extraProtectedPaths`): **always** require one-time binary confirmation (`Yes` / `No`, never auto-granted), even in `shadow` or `off` mode.

---

## Quick Start

### Try it once from a local checkout (no persistent install)

```bash
omp -e ./src/index.ts
```

Inside OMP, run `/safety-judge status`. On a fresh default config you should see `ENFORCE` and `profile=balanced`.

### Persistent install (directory extension)

```bash
mkdir -p ~/.omp/agent/extensions \
  && git clone https://github.com/natebrockert/omp-safety-judge.git ~/.omp/agent/extensions/omp-safety-judge
```

Optional — also link the interactive configuration skill:

```bash
mkdir -p ~/.omp/agent/skills \
  && ln -s ~/.omp/agent/extensions/omp-safety-judge/skills/configure-safety-judge \
           ~/.omp/agent/skills/configure-safety-judge
```

Start a new OMP session and run `/safety-judge status` to verify it loaded.

> No judge configuration is required to load the extension. If no judge model is configured, judge-eligible calls simply ask for manual confirmation in `enforce` mode — the extension never guesses a provider or probes an unconfigured local port.

### Configure your judge model (optional, recommended)

`omp-safety-judge` is provider-agnostic: it uses whatever judge you already configured in `~/.omp/agent/config.yml` (`modelRoles.judge` and `retry.fallbackChains.judge`) via OMP's native `@oh-my-pi/pi-ai/judgment` adapter — whether that is a local System One server, another local provider, or a hosted provider configured in OMP.

For example, to use a fast local System One judge such as **H2O Lightning 4B** via [LM Studio](https://lmstudio.ai/):

```yaml
# ~/.omp/agent/config.yml
modelRoles:
  judge: lm-studio/h2o-lightning-4b
```

Configure that provider's base URL in OMP's `models.yml` as usual (for standalone local scripts outside OMP, `SAFETY_JUDGE_BASE_URL` can also specify a loopback `/v1/systemone` base URL). To keep judge traffic strictly on localhost, merge these fields into a copy of your complete `~/.omp/agent/safety-judge.json` and install that complete file with `/safety-judge apply <path>` (`/safety-judge apply` replaces the installed file with the confirmed candidate):

```json
{
  "version": 1,
  "judge": {
    "localOnly": true,
    "allowChatFallback": false
  }
}
```

> **Local-only vs. remote judges:**
> - Under `judge.localOnly: true` or OMP `--offline`, non-loopback endpoints and the non-probabilistic chat backend are refused.
> - If your primary `modelRoles.judge`, any `retry.fallbackChains.judge` route, or a `judge.source: "custom"` override points to a remote/cloud model, judge requests may send your current request, prior user messages, tool input, paths, recent actions, `extraPolicyNotes`, and (on Stage 2) current-turn reasoning to that provider. Secret redaction is best-effort. The `strict` profile is a stricter approval policy, not a privacy setting.

### Customize your security profile (interactive interview)

With the optional skill linked, ask OMP:

```text
Help me configure safety-judge for my workflow
```

The skill walks you through a short interview, merges cleanly with any existing config, writes a private `0600` candidate JSON in a fresh `mktemp -d` folder, and gives you the exact `/safety-judge apply <path>` command so you inspect the diff and confirm before anything is installed.

---

## How It Works

```text
Tool call
  ├─ 1. Trusted tools & verified local read-only bash scripts   ──► FAST-ALLOW (no model call)
  ├─ 2. Protected floor (selected agent/config/secret paths,
  │     self-extension, disk/shred tools)                       ──► HARD-LOCK (binary confirm, never auto-granted)
  ├─ 3. Risk classifier (profile-aware rules, outside-workspace
  │     writes, edit deletes, mutating LSP/MCP/eval calls)      ──► Active scoped grant? ──► GRANT-ALLOW
  └─ 4. Judge model (OMP modelRoles.judge):
        • Stage 1: user request + untrusted tool input +
          recorded context (excludes assistant reasoning)       ──► allow / ask
        • Stage 2 (if Stage 1 allows & thinking present):
          veto-only coherence check on current-turn reasoning   ──► allow / veto → ask
        • If ask: plain-English summary card + approval picker
```

### Key Capabilities

- **Three built-in profiles** (`relaxed`, `balanced` [default], `strict`) that scale monotonically from minimal prompts to high-caution review — plus declarative customization in `~/.omp/agent/safety-judge.json`. See [docs/PROFILES.md](./docs/PROFILES.md) and starter templates in [examples/](./examples/).
- **Scoped approvals with clear boundaries.** Grantable non-protected prompts offer **Allow once**, **Allow for this turn**, **Allow for 15 min**, and (in `relaxed`/`balanced`) **Always allow** — disabled and ignored in `strict` (non-grantable calls such as protected targets, outside-workspace edit deletions, unresolved URI writes, or compound multi-rule commands use a one-time binary confirmation if prompted). Read the scope label carefully before granting:
  - SSH/SCP/SFTP grants target parsed host/port endpoints (routing overrides like `-o HostName=...` or unresolved variables skip the judge and require one-time binary review).
  - Outside-workspace `write`/`edit` grants cover a specific target directory (never deletions).
  - **Bash deletion grants are keyed by the effective working directory (plus eligible linked git worktrees) and rule — not by file path**, so a turn/timed/always `rm` grant can authorize deleting a different non-protected target outside the workspace. Use **Allow once** whenever you intend to approve only one specific file or container.
- **Plain-English confirmation cards.** Cards show redacted excerpts (up to 4 flagged bash segments clipped at 140 chars each, redacted edit/patch summaries or unrecognized-input keys/excerpts on `edit`/`write`, and concise operation summaries for `github`/`gitlab`/`manage_skill`) plus the agent's stated intent when available. If an updated extension version is detected on disk, cards and `/safety-judge status` display a reload notice. If the target is unclear, decline and ask for a smaller command.
- **Verified local file ownership & delegated context.** For supported local file/directory creations in `write`, `bash`, and literal `eval` creations with a `toolCallId`, the extension checks that the path was absent before execution and present after a successful `tool_result` so cleaning up newly created scratch files can be distinguished from pre-existing files. In delegated subagent workflows, the subagent's task prompt is passed only as clearly labeled untrusted context (`delegated_task_untrusted`), never as human authorization to modify pre-existing or protected targets.
- **Multi-root workspaces & config overlays.** Honors OMP's `--add-dir`, `workspace.additionalDirectories`, `--config`, and `PI_CONFIG_FILES` overlays for workspace roots and `modelRoles.judge` resolution, while rejecting overly broad system roots and protecting every active `--config`/`PI_CONFIG_FILES` overlay file on the immutable floor.
- **Optional Layer 1 hard-denies.** Pair with OMP's native `bash.patterns` rules (see [examples/config-layer1-deny.yml](./examples/config-layer1-deny.yml)) for unconditional Bash denies such as `rm -rf /`.

---

## Built-in Profiles

| Setting | `relaxed` | `balanced` *(default)* | `strict` |
| --- | :---: | :---: | :---: |
| Protected floor (`~/.omp/agent` core files, active `--config`/`PI_CONFIG_FILES` overlays, `~/.ssh`, `~/.gnupg`, `~/.aws`, `.git/hooks`, `.git/config`, `/etc/`, `/System/`, disk/shred tools, `github`/`gitlab` checkout) | Hard-locked | Hard-locked | Hard-locked |
| Extra protected paths (`.env`, `.env.<suffix>`, `~/.kube`, `~/.docker/config.json`, `~/.npmrc`, `~/.pypirc`) | — | — | Hard-locked |
| Judge min `P(allow)` threshold | `55%` | `60%` | `75%` |
| Judge outside-workspace `write`/`edit`/`ast_edit` | No | Yes | Yes |
| Mutating `lsp` workspace edits (`rename`, `codeAction`, `format`) | Fast-allow *(in-workspace)* | Judged *(per-action grant)* | One-time binary confirm |
| Built-in `github` / `gitlab` / `manage_skill` | Read-only fast-allow; PR/MR create/update, force pushes & skill deletes judged; checkouts hard-locked | Read-only fast-allow; all mutations judged *(separate force-push scope)*; checkouts hard-locked | Read-only fast-allow; all mutations judged *(no Always grant, headless block)*; checkouts hard-locked |
| `proc://` control (`kill`, `mode`, stdin) | Fast-allow | Judged *(scoped grant)* | Judged *(no Always grant)* |
| Intra-session `agent://` messaging *(peers/controls still gated)* | Fast-allow | Fast-allow | Fast-allow |
| Judge outer SSH/SCP/SFTP & non-destructive Docker | No *(nested `rm`/SQL still caught)* | Yes *(verified read-only SSH fast-allows)* | Yes *(verified read-only SSH fast-allows)* |
| Judge normal `git push`, mutating `curl`/`wget`, package installs | No | No | Yes |
| `"Always allow"` persistent grants | Allowed | Allowed | Disabled & ignored |
| Early headless block (no interactive UI, no matching grant) | Protected floor, oversized/truncated calls, outside-workspace edit deletes, and unresolved URI writes | Protected + high-impact rules | Protected + all risky rules |
| Stage 2 coherence timeout / malformed answer | Fail-open to Stage 1 | Fail-open to Stage 1 | Fail-closed (`ask`) |

In any profile, if a judge returns `ask` when no interactive confirmation UI is available (headless / subagent context), the call still blocks unless running non-protected `shadow` mode. See [docs/PROFILES.md](./docs/PROFILES.md) for the full schema, path-matching rules, and transactional reload behavior.

---

## Slash Commands

| Command | Description |
| --- | --- |
| `/safety-judge` or `status` | Show loaded extension version (plus stale-on-disk reload warning if updated), mode, active profile, configured primary judge selector/route, counters, active grant count, and any config error |
| `/safety-judge enforce` (alias `on`) | Normal enforcement mode *(default)* |
| `/safety-judge shadow` | Log & toast would-ask decisions without blocking *(protected floor still enforced)* |
| `/safety-judge off` | Skip model judge for this session after interactive confirm *(protected floor stays active)* |
| `/safety-judge profile [name]` | Inspect or switch session profile (`relaxed` / `balanced` / `strict`; loosening requires confirm) |
| `/safety-judge test <bash cmd>` | Dry-run the installed extension classifier on a Bash command without executing it (does not evaluate OMP `bash.patterns`, grants, or model reachability) |
| `/safety-judge apply <file>` | Validate a candidate JSON, show an effective-policy diff, and atomically install to `safety-judge.json` (`0600`) after interactive confirm |
| `/safety-judge recent [n]` | Show the last `n` audit log entries (default `8`, clamped `1..25`) from `safety-judge.jsonl` |
| `/safety-judge grants` | List active turn, timed, and saved persistent grants (note: `strict` ignores saved persistent grants) |
| `/safety-judge revoke [all]` | Immediately clear all in-memory turn/timed grants; interactively confirm before deleting saved persistent grants for this workspace (or `all` workspaces) |

Session boundaries (`session_start`, `session_switch`, `session_clear`) automatically reset mode to `enforce`, clear any session profile override, clear in-memory turn/timed grants, and reset ownership tracking (saved persistent grants remain on disk).

Passing `--no-judge` to OMP forces manual review when a call reaches the judge step (after `mode === "off"` and active grant checks; unlike `/safety-judge off`, it never skips checks). Passing `--offline` enforces `localOnly` for the process.

---

## FAQ & Troubleshooting

- **Why am I getting manual prompts when I haven't configured a judge model?**
  When no judge selector is configured (`modelRoles.judge`, `retry.fallbackChains.judge`, or `judge.source: "custom"`), the extension never guesses a provider or probes a local port — judge-eligible calls fail closed to manual confirmation in `enforce` mode.
- **Where are audit logs and grants stored?**
  In your active OMP agent directory (default `~/.omp/agent/`), created with `0600` permissions: `safety-judge.jsonl` (rotates at 5 MB), `safety-judge.json`, and `safety-judge-grants.json`. View recent decisions anytime with `/safety-judge recent 20`.
- **How do I pause prompts briefly without turning off the protected floor?**
  Run `/safety-judge shadow` (logs and toasts what would have prompted) or `/safety-judge off` (skips the judge for this session). Both keep the protected floor enforced and automatically reset back to `enforce` on a new session.
- **How do I update or uninstall?**
  - **Update:**
    ```bash
    git -C ~/.omp/agent/extensions/omp-safety-judge pull
    ```
    Then restart OMP.
  - **Uninstall (preserves your saved config, grants, and audit log by default):**
    Remove `~/.omp/agent/extensions/omp-safety-judge` and `~/.omp/agent/skills/configure-safety-judge`, then restart OMP. If you also want to remove saved state, delete the exact files `~/.omp/agent/safety-judge.json`, `~/.omp/agent/safety-judge-grants.json`, and `~/.omp/agent/safety-judge.jsonl` (plus `~/.omp/agent/safety-judge.jsonl.1` if rotated).

---

## Development & Contributing

```bash
# Install dev dependencies (TypeScript + OMP types)
bun install

# Typecheck against @oh-my-pi/pi-coding-agent & @oh-my-pi/pi-ai
bun run typecheck

# Fast deterministic test suite (no network or live model required)
bun test

# Optional live judge scenario suite (requires a running local System One judge)
SAFETY_JUDGE_BASE_URL=http://127.0.0.1:1234 SAFETY_JUDGE_MODEL=lm-studio/h2o-lightning-4b bun run test:live
```

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for module boundaries and invariants, and [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a PR.

## License

[MIT](./LICENSE)
