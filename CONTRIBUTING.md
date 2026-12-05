# Contributing to `omp-safety-judge`

Thanks for helping improve `omp-safety-judge`!

## Scope & Threat Model

`omp-safety-judge` is an **intent-aware approval assistant for trusted OMP sessions, not an OS sandbox**. Bug reports and PRs are most helpful when they target:

- False positives (benign developer commands unnecessarily prompting)
- False negatives in recognized destructive operations, protected paths, or grant scoping
- Compatibility with Oh My Pi (OMP) releases and `@oh-my-pi/pi-ai/judgment`
- Clearer confirmation cards, profiles, or documentation

Attempts to harden the extension into an adversarial sandbox against arbitrary untrusted code execution are out of scope — use OS permissions, containers, or VMs for hard isolation.

## Before Opening a PR

```bash
bun install
bun run typecheck
bun test
```

If you have a local System One judge running (e.g. LM Studio with `h2o-lightning-4b`), you can also run the opt-in live suite:

```bash
SAFETY_JUDGE_BASE_URL=http://127.0.0.1:1234 SAFETY_JUDGE_MODEL=lm-studio/h2o-lightning-4b bun run test:live
```

Keep tests focused on real hook behavior and enforcement decisions (no brittle mocks mirroring internal implementation), and never include personal hostnames, paths, or credentials in fixtures or docs.
