---
name: configure-safety-judge
description: Interactively design or update your OMP safety-judge profile (~/.omp/agent/safety-judge.json) through a short security interview and safe human-reviewed apply flow.
---

# Configure `omp-safety-judge`

Help the user choose a built-in security profile (`relaxed`, `balanced`, or `strict`) and safely customize `<agentDir>/safety-judge.json`.

## Hard Rules (Never Violate)

1. **NEVER edit `<agentDir>/safety-judge.json` directly.** Always write a candidate JSON into a fresh private temp directory (`mktemp -d`) with `0600` permissions, and hand the exact `/safety-judge apply <absolute-path>` command to the user so they review the diff and confirm.
2. **Merge, never silently replace.** When updating an existing `safety-judge.json`, start from the **complete installed JSON** and change only the fields the user asked to change — preserve all other fields, nested `judge` settings, `extraProtectedPaths`, `extraReadOnlyBins`, and `extraRiskRules`. Explicitly call out every field or entry you are removing.
3. **Stop on broken existing config.** If `<agentDir>/safety-judge.json` exists but is unreadable or invalid JSON, **stop immediately** and show the error to the user rather than rebuilding from defaults.
4. **Never inspect or echo secrets.** Read only `modelRoles.judge` (and `retry.fallbackChains.judge`) from `<agentDir>/config.yml`. Do not print unrelated config sections, credentials, or private hostnames/paths into a shared transcript without permission.
5. **Be honest about boundaries.** `omp-safety-judge` is an intent-aware approval assistant, not an OS sandbox. Never claim `extraPolicyNotes` is a hard lock (it is a model hint only).

---

## Step 1 — Resolve Active Agent Directory & Inspect Current State (Read-Only)

1. Determine the extension's active agent directory using the exact same precedence as `src/types.ts`:
   - `PI_CODING_AGENT_DIR` (if set)
   - `PI_CONFIG_DIR` + `/agent` (if set; relative paths resolve against `$HOME`)
   - `~/.omp/profiles/<OMP_PROFILE or PI_PROFILE>/agent` (if set to `[A-Za-z0-9._-]+`)
   - `~/.omp/agent` (default)
2. Check if `<agentDir>/safety-judge.json` exists:
   - If it exists and is valid JSON, load the full object as your starting baseline.
   - If it exists and is invalid JSON or unreadable, stop and report the error.
3. Check `<agentDir>/config.yml` **only** for `modelRoles.judge` and `retry.fallbackChains.judge` so you know whether a native loopback judge (e.g. `lm-studio/h2o-lightning-4b`) or remote judge is configured.

---

## Step 2 — Run a Concise Security Interview (4–6 Questions)

Ask the user plainly in one compact message (adapt or skip questions already answered by an existing config or their prompt):

1. **Base posture:**
   - `relaxed` — low friction for local dev (deletions, destructive git/SQL/Docker, `sudo`, protected floor; fast-allows outside-workspace writes and outer SSH).
   - `balanced` *(recommended default)* — also judges outside-workspace writes, mutating SSH/SCP/SFTP (verified read-only SSH fast-allows), Docker lifecycle, service restarts, and process kills.
   - `strict` — adds `.env` / `.env.<suffix>` / `~/.kube` / `~/.docker/config.json` / `~/.npmrc` / `~/.pypirc` to the protected floor, judges normal `git push` / mutating `curl` / package installs, disables & ignores `"Always allow"` grants, and fails closed on Stage 2 errors.
2. **Judge privacy & routing:**
   - Keep `source: "omp-role"` (uses OMP's `modelRoles.judge`) or pin a custom model?
   - Require `localOnly: true` (refuses non-loopback endpoints and chat fallback)? Note: `strict` is an approval policy, not a privacy setting — set `localOnly: true` if payloads must stay on localhost.
3. **Extra protected paths (always hard-locked):**
   - Any directories or files that should always require one-time binary confirmation (e.g. `"/srv/prod-secrets"`, `"~/.config/rclone"`, `"re:^/boot/"`)? Plain paths match the directory and descendants (not similarly named siblings); prefix regexes with `re:`.
4. **Custom risk rules (`extraRiskRules`):**
   - Any domain-specific commands to gate (e.g. `terraform apply|destroy`, `kubectl delete|apply|rollout restart`, `helm upgrade`, `aws ... delete`)?
   - For each rule, ask whether it should be **judged** (`forceAsk: false`) or **always ask a human** (`forceAsk: true` in `enforce` mode — note `blockHeadless: true` alone does not force interactive confirmation).
5. **Optional workflow friction reducers (leave empty by default):**
   - `extraSafeTempRoots` (narrow scratch directories outside repos)?
   - `extraReadOnlyBins` (read-only CLI leaves for SSH inspection — note shells/mutators like `sh`, `bash`, `docker`, `git`, `kubectl`, `terraform` are rejected even with subcommands; 1-token leaves match exact single arg, 2-token leaves allow trailing args so trust only when flags/trailing args are safe)?
   - `trustedToolPrefixes` (leave empty unless the user explicitly names a trusted read-only MCP prefix — a prefix exempts all matching tools including future ones)?
6. **Optional plain-English policy note (`extraPolicyNotes`, <= 300 chars):**
   - Any soft guidance for the judge model (remind the user this is a model hint, not a deterministic lock)?

---

## Step 3 — Build & Validate the Candidate JSON Safely

1. Start from the complete existing `<agentDir>/safety-judge.json` (if updating) or `{ "version": 1, "profile": "<chosen>" }` (if creating fresh), and apply only the requested changes.
2. Double-check every validator rule before writing:
   - `version` is `1`; `profile` is `relaxed` | `balanced` | `strict`.
   - Omit `judge.model` when `judge.source` is `"omp-role"` (it is only used when `source: "custom"`).
   - `extraProtectedPaths`: plain literal prefixes (e.g. `"/srv/prod-secrets"`) or explicit `re:<regex>` (max 32).
   - `extraRiskRules`: unique `id` (`2..48` chars, must not collide with built-in IDs), `label` (`1..80` chars), valid non-ReDoS regex (`<= 512` chars).
   - `extraPolicyNotes`: `<= 300` chars.
3. Create a fresh private directory and write `candidate.json` with mode `0600`:
   ```bash
   cand_dir=$(mktemp -d) && chmod 700 "$cand_dir"
   # write candidate JSON to "$cand_dir/candidate.json" and chmod 600 "$cand_dir/candidate.json"
   ```
   Never reuse a shared `/tmp/safety-judge-candidate.json` path.

---

## Step 4 — Review, Apply, Then Dry-Run

Present to the user:
1. A short summary of the candidate policy (calling out every addition, change, and removal).
2. The exact apply command using the private candidate's absolute path:
   ```text
   /safety-judge apply <exact-path-to-candidate.json>
   ```
   Remind the user that `/safety-judge apply` displays the effective policy diff before writing and they can cancel to keep the existing config unchanged.
3. **After applying**, suggest representative positive and negative dry-runs against the installed classifier (remember `/safety-judge test` evaluates the **installed** config on Bash commands only — it does not test a candidate file, OMP `bash.patterns`, grants, or model reachability):
   - e.g. `/safety-judge test git push` (`ELIGIBLE FOR JUDGE` on `strict`, `FAST-ALLOW` on `balanced` outside the protected package)
   - plus one positive and one negative command for any custom `extraRiskRules` or `extraProtectedPaths` they added.
4. Remind the user they can remove the temporary `$cand_dir` once applied.
