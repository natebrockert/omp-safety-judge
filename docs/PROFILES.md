# Security Profiles & Configuration Reference

`omp-safety-judge` reads user policy from `<agentDir>/safety-judge.json` (`0600` permissions). There is **no automatic repository config discovery** — the active agent directory is resolved in this order:

1. `PI_CODING_AGENT_DIR` (if set; `~/` expanded, relative resolved against cwd)
2. `PI_CONFIG_DIR` + `/agent` (if set; `~/` expanded, relative resolved against `$HOME`, matching OMP)
3. `~/.omp/profiles/<OMP_PROFILE or PI_PROFILE>/agent` (when set to a valid profile name `[A-Za-z0-9._-]+`)
4. `~/.omp/agent` (default)

If `safety-judge.json` does not exist, the extension runs with the built-in **`balanced`** profile.

---

## Built-in Profiles

Every profile builds monotonically on top of the **immutable protected floor**:
- **Self-protection:** the extension package/file itself, active `--config` / `PI_CONFIG_FILES` YAML overlays, and the active agent directory's `safety-judge.json`, `safety-judge.jsonl`, `safety-judge-grants.json`, `config.yml`/`config.yaml`, `models.yml`/`models.yaml`, `auth.json`, `.env`/`.env.*`, `extensions/`, and `rules/`.
- **System, git & credential targets:** `~/.ssh`, `~/.gnupg`, `~/.aws`, `.git/hooks`, `.git/config` (including `github` `pr_checkout` and `gitlab` `mr_checkout`), `/etc/`, `/System/`.
- **Destructive disk & wipe tools:** `shred`, `dd of=/dev/...`, `mkfs`, `wipefs`, `sgdisk`, `zfs destroy`, `zpool destroy`, and macOS `diskutil` destructive verbs (`erase`, `eraseDisk`, `eraseVolume`, `eraseOptical`, `partition`, `partitionDisk`, `zeroDisk`, `randomDisk`, `secureErase`, `apfs deleteContainer/deleteVolume/eraseVolume`, `coreStorage delete`, `appleRAID delete`).

Recognized writes/mutations to protected floor targets **always** require one-time binary interactive confirmation, cannot be covered by timed or persistent grants, and remain active in `shadow` and `off` modes. Reads may pass unless blocked elsewhere.

### 1. `relaxed` — Low-friction local dev
- **Min `P(allow)`:** `0.55`
- **Judged:** File/directory deletions (`rm`, `unlink`, `find -delete`, `xargs rm`, `rsync --delete`, `truncate`, inline interpreter deletions, `edit` deletions), destructive git (`push --force`/`--delete`, `reset --hard`, `clean -f`, `checkout --`/`-f`, `restore` worktree, `branch -D`, `stash drop/clear`, `update-ref -d`), destructive Docker (`rm`/`rmi`/`prune`/`stop`/`kill`/`down`), destructive SQL (`DROP`/`TRUNCATE`/`DELETE FROM`), `sudo`, recursive `chmod`/`chown`/`chflags`, remote/encoded shell pipes (`curl | sh`, `base64 -d | sh`), cross-session `agent://<pid>` messages and `agent://<id>/model|effort` controls, `github`/`gitlab` PR/MR create/update and force pushes (`force`/`forceWithLease`), `manage_skill` deletes, and mutating non-trusted MCP/external tools.
- **Fast-allowed:** Outside-workspace `write`/`edit`, recognized in-workspace mutating `lsp` edits (`rename`, `rename_file`, `code_actions` with `apply: true`, `format`), read-only `lsp`/`github`/`gitlab` inspections, non-force `github` `pr_push` / `gitlab` `mr_push` / `mr_note` / `mr_discussion_resolve` / `job_retry`, `manage_skill` `create`/`update`, intra-session `agent://` coordination messages, `proc://` control writes (`kill`/`mode`/stdin), outer `ssh`/`scp`/`sftp` *(nested destructive commands like `ssh host 'rm -rf ...'` and remote protected-path writes are still caught)*, non-destructive Docker (`up`/`restart`/`pull`/`run`), normal `git push`, mutating `curl`/`wget`, package installs.
- **Grants:** `turn`, `15m`, and `always` enabled.
- **Headless:** Only protected floor rules, oversized truncated payloads, outside-workspace edit deletes, and unresolved URI writes auto-block; note that if a judge returns `ask` with no interactive UI, the call still blocks because no user can confirm.

### 2. `balanced` *(recommended default)* — High-safety daily driver
Everything in `relaxed`, plus:
- **Min `P(allow)`:** `0.60`
- **Judged:** Outside-workspace `write`/`edit`/`ast_edit` (excluding safe temp roots, linked git worktrees when cwd is a repo root, and valid non-broad `--add-dir` / `workspace.additionalDirectories` roots), in-workspace mutating `lsp` edits *(per-action grant; outside-workspace, untargeted, or opaque `lsp` `request` calls require forced one-time review)*, `github`/`gitlab` mutating ops *(separate force-push scopes; checkouts hard-locked)*, `manage_skill` `create`/`update`/`delete`, `proc://` writes (`kill`, `mode`, stdin), `ssh`/`scp`/`sftp`/`remote rsync` *(verified read-only SSH inspection pipelines fast-allow with no model call)*, non-destructive Docker lifecycle (`restart`/`up`/`pull`/`run`), `launchctl`/`systemctl` changes, forceful process kills (`kill -9`/`pkill`/`killall`).
- **Grants:** `turn`, `15m`, and `always` enabled.
- **Headless:** High-impact rules auto-block in subagents unless a matching non-protected user grant already exists (intra-session `agent://` coordination fast-allows; in-workspace `lsp` workspace edits remain judge-eligible).

### 3. `strict` — High-caution / production environments
Everything in `balanced`, plus:
- **Min `P(allow)`:** `0.75`
- **Extra protected paths (hard-locked):** `.env` and `.env.<suffix>`, `~/.kube`, `~/.docker/config.json`, `~/.npmrc`, `~/.pypirc`.
- **Forced one-time review (`forceAsk`):** Mutating `lsp` workspace edits and `agent://<id>/model|effort` controls.
- **Judged:** Normal `git push`, mutating HTTP requests (`curl -X POST/PUT/PATCH/DELETE`, `-d`/`--json`/`-F`/`-T`, `wget --post-data`), and package installs (`npm`/`pnpm`/`yarn`/`bun`/`pip`/`uv pip`/`brew`/`apt`/`apk`/`cargo`).
- **Grants:** `"Always allow"` is **disabled** in the picker, and any previously saved persistent grants on disk are **ignored** while `strict` is active.
- **Headless:** All risky rules block in headless/subagent contexts unless a non-protected turn/timed grant covers them (intra-session `agent://` coordination remains fast-allowed).
- **Stage 2 coherence:** Fails closed (`ask`) if Stage 2 times out, errors, or returns a malformed/non-`"coherent"` answer (provider-generated heading-only summary stubs are skipped from Stage 2 in all profiles).

> **Note:** `strict` is a stricter approval policy, **not** a privacy setting. To keep judge payloads strictly on localhost, set `"judge": { "localOnly": true, "allowChatFallback": false }` and use a loopback native judge.

---

## Full `safety-judge.json` Schema

```json
{
  "version": 1,
  "profile": "balanced",
  "judge": {
    "source": "omp-role",
    "localOnly": false,
    "allowChatFallback": false,
    "minAllowProbability": 0.65,
    "timeoutMs": 15000
  },
  "extraProtectedPaths": [
    "/srv/prod-secrets",
    "~/.config/rclone",
    "re:^/boot/"
  ],
  "extraSafeTempRoots": [
    "~/scratch"
  ],
  "trustedToolPrefixes": [],
  "extraReadOnlyBins": [
    "mycli:info",
    "mycli:status logs"
  ],
  "extraRiskRules": [
    {
      "id": "terraform-apply",
      "label": "terraform apply/destroy",
      "pattern": "\\bterraform\\b[^;&|\\n]*\\b(?:apply|destroy)\\b",
      "blockHeadless": true,
      "forceAsk": false
    }
  ],
  "extraPolicyNotes": "Never allow restarting production databases without explicit user approval in the current message."
}
```

### Field Reference & Guardrails

- **`version`**: Must be `1`.
- **`profile`**: `"relaxed"` | `"balanced"` | `"strict"` (defaults to `"balanced"`).
- **`judge`**:
  - `source`: `"omp-role"` *(default — uses `modelRoles.judge` and `retry.fallbackChains.judge` merged across `config.yml`, `PI_CONFIG_FILES`, and CLI `--config` overlays)* or `"custom"` *(requires `judge.model`, e.g. `"lm-studio/h2o-lightning-4b"` — ignored when `source` is `"omp-role"`).*
  - `localOnly`: When `true` (or when OMP runs with `--offline`), rejects non-loopback judge endpoints, blocks HTTP redirects on native/direct loopback requests, and **refuses** the non-probabilistic chat fallback (since `chatTextBackend` exposes no `fetch` override).
  - `allowChatFallback`: Default `false`. Only set `true` if your configured judge is a regular chat LLM rather than a native System One model (chat fallback is non-probabilistic, assigns synthetic `pAllow=1` on `allow`, and is refused under `localOnly`).
  - `minAllowProbability`: Number in `[0.50, 0.99]`. Clamped to `max(value, profile.minAllowProbability)` so config can tighten — never weaken — the selected profile's floor.
  - `timeoutMs`: Stage 1 judge timeout in `[2000, 60000]` ms (default `15000`). Stage 2 coherence deadlines are `4000` ms (native/direct) and `6000` ms (chat); optional reason-tag enrichment is `2500` ms (native/direct).
- **`extraProtectedPaths`** *(max 32)*:
  - **Literal path prefixes** *(recommended)*: plain paths like `"/srv/prod-secrets"`, `"/srv/prod-secrets/"`, or `"~/.config/rclone"` are normalized (trailing `/` stripped) and anchored to match the path itself and any descendant — not a sibling like `/srv/prod-secrets-backup`.
  - **Explicit regexes**: prefix with `re:` (e.g. `"re:^/boot/"`) or a leading `^` (e.g. `"^/boot/"`, kept for backwards compatibility).
  - Always hard-locked (one-time binary confirmation, never auto-granted).
- **`extraSafeTempRoots`** *(max 16)*: Absolute directories treated like `/tmp` for outside-workspace `write`/`edit` checks. Validator rejects canonicalized broad system roots (`/`, `/Users`, `/home`, `/var` including macOS `/private/var`, `/private`, `/etc`, `/System`, `$HOME`) and paths on the immutable floor (it does not cross-check every custom/profile protected path — keep safe roots narrowly scoped).
- **`trustedToolPrefixes`** *(max 16, min 4 chars each)*: Non-core tool names/prefixes that fast-allow without inspection (e.g. an internal read-only MCP prefix). **Leave empty by default** — a prefix exempts every matching tool, including future tools. Cannot exempt `bash`, `write`, `edit`, `ast_edit`, `eval`, `python`, `node`, `sh`, `github`, `gitlab`, or `manage_skill`.
- **`extraReadOnlyBins`** *(max 32)*: Additional binaries or subcommands recognized as read-only in **both** local Bash classification and verified read-only SSH inspection pipelines:
  - `"bin"` — trusts **all** arguments to `bin`.
  - `"bin:sub"` (1-token leaf) — matches **only** when `bin` has **exactly one** non-flag positional argument (`sub`), so `"ha:addons"` will NOT match `"ha addons restart"`.
  - `"bin:sub1 sub2"` (2-token leaf) — matches when the first two non-flag positional arguments are `sub1 sub2` (trailing positional arguments are allowed; trust only when flags and trailing arguments are read-only in that CLI).
  - Shells, interpreters, network tools, and mutators (`sh`, `bash`, `rm`, `sudo`, `python`, `node`, `curl`, `ssh`, `docker`, `git`, `kubectl`, `terraform`, `systemctl`, `launchctl`, etc.) **cannot be added even with a subcommand**.
- **`extraRiskRules`** *(max 32)*: Custom Bash regex rules.
  - `id`: unique `2..48` char identifier (`[a-z0-9][a-z0-9._-]+`), must not collide with built-in rule IDs.
  - `label`: `1..80` chars.
  - `pattern`: regex string (max 512 chars; checked with a heuristic against classic nested-quantifier ReDoS patterns — not a formal safety proof).
  - `blockHeadless` *(optional, default `false`)*: forces early headless blocking (without calling the judge) in `balanced` and `strict` when no active grant matches; does **not** force early headless blocking under `relaxed` (though any judge `ask` still blocks when no interactive UI is available) and does **not** force confirmation in interactive sessions.
  - `forceAsk` *(optional, default `false`)*: skips the judge and requires one-time binary human confirmation in `enforce` mode.
- **`extraPolicyNotes`** *(max 300 chars)*: Short plain-English hint appended to the Stage 1 judge prompt. **Model hint only — never a hard lock** (use `extraProtectedPaths` or `extraRiskRules` with `forceAsk: true` for deterministic enforcement).

---

## Safe Transactional Loading & Applying

1. **Cold start with broken JSON:** fails closed to `strict` + manual review for every risky call (never downgrades to stock `balanced`).
2. **Hot-reload after a valid config was already loaded:** if `safety-judge.json` is broken or disappears, the extension keeps the last valid policy in memory, logs `config_error` to `safety-judge.jsonl`, and surfaces `CONFIG_ERROR` in `/safety-judge status` and `/safety-judge profile`.
3. **Interactive install via `/safety-judge apply <file>`:** validates schema + regexes, computes an effective-policy diff across the documented policy fields, prompts for interactive confirmation, rechecks the candidate file digest and active policy generation before writing, writes atomically (`0600`), and invalidates in-memory turn/timed grants on policy generation change.
