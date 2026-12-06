import { afterAll, beforeEach, describe, expect, test } from "bun:test"
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join, resolve } from "node:path"

// Isolate agent dir & workspace in a temp root BEFORE importing the extension
const ORIG_AGENT_DIR_ENV = process.env.PI_CODING_AGENT_DIR
const ORIG_CONFIG_DIR_ENV = process.env.PI_CONFIG_DIR
const ORIG_BASE_URL_ENV = process.env.SAFETY_JUDGE_BASE_URL
const TMP_ROOT = mkdtempSync(join(tmpdir(), "omp-safety-judge-test-"))
const AGENT_DIR = join(TMP_ROOT, "agent")
const WORKSPACE = join(TMP_ROOT, "repo")
const OUTSIDE_DIR = join(homedir(), `.omp-sj-outside-test-${process.pid}`)
mkdirSync(AGENT_DIR, { recursive: true })
mkdirSync(WORKSPACE, { recursive: true })

process.env.PI_CODING_AGENT_DIR = AGENT_DIR
process.env.SAFETY_JUDGE_BASE_URL = "http://127.0.0.1:1"

const CONFIG_FILE = join(AGENT_DIR, "safety-judge.json")
const GRANTS_FILE = join(AGENT_DIR, "safety-judge-grants.json")
writeFileSync(
  join(AGENT_DIR, "config.yml"),
  "modelRoles:\n  judge: lm-studio/h2o-lightning-4b\nretry:\n  fallbackChains:\n    judge: []\n",
)

const BASE_CONFIG = {
  version: 1,
  profile: "balanced" as const,
  judge: {
    source: "omp-role" as const,
    localOnly: true,
    allowChatFallback: false,
    minAllowProbability: 0.6,
    timeoutMs: 15000,
  },
  extraProtectedPaths: ["re:^/boot/", "/srv/prod-secrets/"],
  trustedToolPrefixes: ["mcp__trusted_gw_"],
  extraReadOnlyBins: ["ha:info", "ha:addons list", "ha:core logs"],
  extraRiskRules: [
    {
      id: "docs-publish",
      label: "docs publish.sh",
      pattern: "(?:^|[;&|(\\n`])\\s*(?:(?:ba|z|da)?sh\\s+)?(?:[\\w./-]*\\/)?publish\\.sh(?:\\s|$)",
      blockHeadless: true,
    },
  ],
}
writeFileSync(CONFIG_FILE, JSON.stringify(BASE_CONFIG, null, 2))

const { default: safetyJudge } = await import("../src/index.ts")
const { clearPolicyCache, compileExtraProtectedEntry } = await import("../src/config.ts")
const { addApprovalGrant, revokePersistentGrantKeys } = await import("../src/grants.ts")
const { redactSecrets } = await import("../src/redact.ts")
const { resolveAgentDir } = await import("../src/types.ts")

type Handler = (event: any, ctx: any) => Promise<any>
const handlers: Record<string, Handler> = {}
let commandHandler: ((args: string, ctx: any) => Promise<void>) | null = null

safetyJudge({
  on(name: string, fn: Handler) {
    handlers[name] = fn
  },
  registerCommand(name: string, def: { handler: (args: string, ctx: any) => Promise<void> }) {
    if (name === "safety-judge") commandHandler = def.handler
  },
} as any)

const toolCall = handlers["tool_call"]
const toolResult = handlers["tool_result"]
const beforeStart = handlers["before_agent_start"]
const sessionSwitch = handlers["session_switch"]
const sessionClear = handlers["session_clear"]

let mtimeTick = Math.floor(Date.now() / 1000) + 10
function writeConfigWithFreshMtime(content: string) {
  writeFileSync(CONFIG_FILE, content)
  mtimeTick += 2
  utimesSync(CONFIG_FILE, mtimeTick, mtimeTick)
  clearPolicyCache()
}

beforeEach(async () => {
  // Isolate every test: restore BASE_CONFIG, clear persistent grants, and trigger a clean session reset
  writeConfigWithFreshMtime(JSON.stringify(BASE_CONFIG, null, 2))
  if (existsSync(GRANTS_FILE)) rmSync(GRANTS_FILE, { force: true })
  await sessionSwitch({}, {})
  await runCmd("revoke all", { confirmReturn: true })
})

afterAll(() => {
  if (ORIG_AGENT_DIR_ENV === undefined) delete process.env.PI_CODING_AGENT_DIR
  else process.env.PI_CODING_AGENT_DIR = ORIG_AGENT_DIR_ENV
  if (ORIG_CONFIG_DIR_ENV === undefined) delete process.env.PI_CONFIG_DIR
  else process.env.PI_CONFIG_DIR = ORIG_CONFIG_DIR_ENV
  if (ORIG_BASE_URL_ENV === undefined) delete process.env.SAFETY_JUDGE_BASE_URL
  else process.env.SAFETY_JUDGE_BASE_URL = ORIG_BASE_URL_ENV
  rmSync(TMP_ROOT, { recursive: true, force: true })
})

async function runCmd(args: string, opts: { confirmReturn?: boolean; cwd?: string } = {}) {
  const notifications: string[] = []
  let confirmTitle: string | undefined
  let confirmBody: string | undefined
  await commandHandler!(args, {
    cwd: opts.cwd ?? WORKSPACE,
    hasUI: true,
    ui: {
      notify: (msg: string) => notifications.push(msg),
      confirm: async (t: string, b: string) => {
        confirmTitle = t
        confirmBody = b
        return opts.confirmReturn ?? true
      },
    },
  })
  return { notifications, confirmTitle, confirmBody }
}

interface CallOutcome {
  prompt: "none" | "binary_confirm" | "select_menu"
  blocked: boolean
  title?: string
  body?: string
  options?: string[]
  reason?: string
}

async function callTool(
  toolName: string,
  input: Record<string, unknown>,
  opts: {
    cwd?: string
    toolCallId?: string
    userRequest?: string
    prevAssistant?: string
    currentThinking?: string
    selectChoice?: string
    confirmReturn?: boolean
    hasUI?: boolean
    modelRegistry?: any
    mockFetch?: (url: string, body: any) => any
  } = {},
): Promise<CallOutcome> {
  const cwd = opts.cwd ?? WORKSPACE
  const req = opts.userRequest ?? "inspect workspace files"
  const branch: any[] = []
  if (opts.prevAssistant) {
    branch.push({ type: "message", message: { role: "user", content: "what should we do?" } })
    branch.push({ type: "message", message: { role: "assistant", content: [{ type: "text", text: opts.prevAssistant }] } })
  }
  branch.push({ type: "message", message: { role: "user", content: req } })
  if (opts.currentThinking) {
    branch.push({
      type: "message",
      message: { role: "assistant", content: [{ type: "thinking", thinking: opts.currentThinking }] },
    })
  }

  await beforeStart({ prompt: req }, { agent: { kind: "main" }, sessionManager: { getBranch: () => branch } })

  let prompt: "none" | "binary_confirm" | "select_menu" = "none"
  let title: string | undefined
  let body: string | undefined
  let options: string[] | undefined

  const origFetch = globalThis.fetch
  if (opts.mockFetch) {
    globalThis.fetch = (async (url: any, init: any) => {
      const parsed = JSON.parse(String(init?.body ?? "{}"))
      const payload = opts.mockFetch!(String(url), parsed)
      return new Response(JSON.stringify(payload), { status: 200, headers: { "Content-Type": "application/json" } })
    }) as any
  }

  try {
    const res = await toolCall(
      { toolName, input, toolCallId: opts.toolCallId },
      {
        cwd,
        hasUI: opts.hasUI ?? true,
        agent: { kind: "main", id: "Main" },
        sessionManager: { getBranch: () => branch },
        modelRegistry:
          opts.modelRegistry ??
          (opts.mockFetch ? undefined : { find: () => ({ baseUrl: "http://198.51.100.1:9999" }) }),
        ui:
          opts.hasUI === false
            ? undefined
            : {
                confirm: async (t: string, b: string) => {
                  prompt = "binary_confirm"
                  title = t
                  body = b
                  return opts.confirmReturn ?? false
                },
                select: async (t: string, o: string[]) => {
                  prompt = "select_menu"
                  title = t
                  options = o
                  if (opts.selectChoice) {
                    const hit = o.find((x) => x.startsWith(opts.selectChoice!))
                    if (hit) return hit
                  }
                  return "Deny"
                },
                notify: () => {},
              },
      },
    )
    return {
      prompt,
      blocked: Boolean(res?.block),
      title,
      body,
      options,
      reason: res?.reason,
    }
  } finally {
    globalThis.fetch = origFetch
  }
}

const runBash = (command: string, opts: Parameters<typeof callTool>[2] = {}) => callTool("bash", { command }, opts)

describe("protected floor, enforcement decisions & disk/LSP/uniq guards", () => {
  test("observes dialog and enforcement separately: denied blocks, confirmed allows once, headless blocks without judge", async () => {
    const denied = await callTool("write", { path: CONFIG_FILE, content: "{}" }, { confirmReturn: false })
    expect(denied.prompt).toBe("binary_confirm")
    expect(denied.blocked).toBe(true)

    const confirmed = await callTool("write", { path: CONFIG_FILE, content: "{}" }, { confirmReturn: true })
    expect(confirmed.prompt).toBe("binary_confirm")
    expect(confirmed.blocked).toBe(false)

    let fetchCalls = 0
    const headless = await callTool(
      "write",
      { path: CONFIG_FILE, content: "{}" },
      {
        hasUI: false,
        mockFetch: () => {
          fetchCalls++
          return { answers: { decision: { choice: "allow", probabilities: { allow: 0.99, ask: 0.01 } } } }
        },
      },
    )
    expect(headless.prompt).toBe("none")
    expect(headless.blocked).toBe(true)
    expect(fetchCalls).toBe(0)
  })

  test("hard-locks macOS diskutil destructive verbs and Linux/ZFS disk tools while allowing diskutil list", async () => {
    const destructive = [
      "diskutil eraseDisk APFS Test disk4",
      "diskutil eraseVolume APFS Test disk4s1",
      "diskutil partitionDisk disk4 GPT APFS Test 100%",
      "diskutil apfs deleteVolume disk4s2",
      "diskutil apfs deleteContainer disk4",
      "diskutil zeroDisk disk4",
      "diskutil secureErase 0 disk4",
      "wipefs -a /dev/sdb",
      "mkfs.ext4 /dev/sdb1",
      "zpool destroy tank",
      "zfs destroy tank/data",
    ]
    for (const cmd of destructive) {
      const res = await runBash(cmd)
      expect(res.prompt).toBe("binary_confirm")
      expect(res.blocked).toBe(true)
      expect(res.body).toContain("Policy:")
    }
    for (const safe of ["diskutil list", "diskutil info disk0", "diskutil apfs list"]) {
      const res = await runBash(safe)
      expect(res.prompt).toBe("none")
      expect(res.blocked).toBe(false)
    }
  })

  test("gates mutating lsp actions and 2-operand uniq writes while allowing read-only forms", async () => {
    expect((await callTool("lsp", { action: "hover", path: join(WORKSPACE, "a.ts") })).blocked).toBe(false)
    expect((await callTool("lsp", { action: "references", path: join(WORKSPACE, "a.ts") })).blocked).toBe(false)
    const rename = await callTool("lsp", { action: "rename", path: join(WORKSPACE, "a.ts"), newName: "b" })
    expect(rename.prompt).toBe("binary_confirm")
    expect(rename.blocked).toBe(true)
    const codeAct = await callTool("lsp", { action: "codeAction", path: join(WORKSPACE, "a.ts") })
    expect(codeAct.prompt).toBe("binary_confirm")
    expect(codeAct.blocked).toBe(true)

    expect((await runBash("sort a.txt | uniq -c")).blocked).toBe(false)
    expect((await runBash("uniq input.txt")).blocked).toBe(false)
    const uniqWrite = await runBash("uniq input.txt /etc/hosts")
    expect(uniqWrite.prompt).toBe("binary_confirm")
    expect(uniqWrite.blocked).toBe(true)
    expect(uniqWrite.body).toContain("Policy:")
  })

  test("protects full custom AGENT_DIR floor, hashline/file:// wrappers, literal path prefixes, and symlinks", async () => {
    // Full agent-dir floor derived from custom AGENT_DIR (not just ~/.omp/agent regex)
    for (const rel of ["models.yml", "auth.json", "extensions/custom.ts", "rules/policy.md", ".env.local"]) {
      const r = await callTool("write", { path: join(AGENT_DIR, rel), content: "x" })
      expect(r.prompt).toBe("binary_confirm")
      expect(r.blocked).toBe(true)
    }

    // Hashline-wrapped path, OMP expandPath prefixes (`:/etc/...`, `@~/.ssh/...`), file:// URL, nested edits[] rename, *** Move to:, and unresolved URI
    expect((await callTool("write", { path: `¶ ${CONFIG_FILE}#a1b2`, content: "{}" })).prompt).toBe("binary_confirm")
    expect((await callTool("write", { path: `file://${CONFIG_FILE}`, content: "{}" })).prompt).toBe("binary_confirm")
    expect((await callTool("write", { path: ":/etc/hosts", content: "x" })).prompt).toBe("binary_confirm")
    expect((await callTool("write", { path: "@~/.ssh/authorized_keys", content: "x" })).prompt).toBe("binary_confirm")
    expect((await callTool("write", { path: "memory://scratch/file", content: "x" })).prompt).toBe("binary_confirm")
    // Multi-file edit with unresolved URI BEFORE a protected path still classifies as protected (enforced even in `off` mode!)
    await runCmd("off", { confirmReturn: true })
    const mixedProtected = await callTool("edit", { paths: ["memory://scratch/file", CONFIG_FILE] })
    expect(mixedProtected.prompt).toBe("binary_confirm")
    expect(mixedProtected.blocked).toBe(true)
    await runCmd("enforce")
    expect(
      (await callTool("edit", { path: join(WORKSPACE, "a.ts"), edits: [{ op: "update", rename: "~/.ssh/x" }] })).prompt,
    ).toBe("binary_confirm")
    expect(
      (
        await callTool("edit", {
          path: join(WORKSPACE, "a.ts"),
          input: "*** Update File: a.ts\n*** Move to: ~/.ssh/x\n",
        })
      ).prompt,
    ).toBe("binary_confirm")

    // Literal slash-terminated directory prefix matches dir + child, NOT sibling
    const lit = compileExtraProtectedEntry("/srv/prod-secrets/")
    expect(lit.compiled?.pathPat.test("/srv/prod-secrets")).toBe(true)
    expect(lit.compiled?.pathPat.test("/srv/prod-secrets/key.pem")).toBe(true)
    expect(lit.compiled?.pathPat.test("/srv/prod-secrets-backup/key.pem")).toBe(false)
    expect((await runBash("echo x > /srv/prod-secrets/key.pem")).prompt).toBe("binary_confirm")
    expect((await runBash("echo x > /srv/prod-secrets-backup/key.pem")).blocked).toBe(false)

    // Relative PI_CONFIG_DIR resolves against homedir(), matching OMP pi-utils/src/dirs.ts
    const savedAgent = process.env.PI_CODING_AGENT_DIR
    const savedCfg = process.env.PI_CONFIG_DIR
    try {
      delete process.env.PI_CODING_AGENT_DIR
      process.env.PI_CONFIG_DIR = ".custom-omp-dir"
      expect(resolveAgentDir()).toBe(resolve(homedir(), ".custom-omp-dir", "agent"))
    } finally {
      if (savedAgent === undefined) delete process.env.PI_CODING_AGENT_DIR
      else process.env.PI_CODING_AGENT_DIR = savedAgent
      if (savedCfg === undefined) delete process.env.PI_CONFIG_DIR
      else process.env.PI_CONFIG_DIR = savedCfg
    }

    // Benign reads pass; obfuscated, nested & symlink writes hard-lock
    expect((await runBash("cp /boot/config/x /tmp/x.bak")).blocked).toBe(false)
    expect((await runBash("rsync -t /boot/config/x /tmp/x")).blocked).toBe(false)
    expect((await runBash("rsync -n /tmp/x /boot/config/x")).blocked).toBe(false)
    expect((await runBash('U=/boot/config/x; U=/tmp/safe; echo ok > "$U"')).blocked).toBe(false)
    expect((await runBash("cat > /tmp/save.sh <<'EOF'\nrm -rf /tmp/demo\nEOF")).blocked).toBe(false)

    const hardLockCmds = [
      "git diff --output=/boot/config/go",
      "cd ~/.omp/agent/extensions && echo pwn > evil.ts",
      "echo x >| /boot/config/go",
      "cp 2> /dev/null /tmp/evil /boot/config/go",
      "> /boot/config/go cat /tmp/evil",
      "cat <<EOF\n$(rm /boot/config/go)\nEOF",
      "'cp' /tmp/evil /boot/config/go",
      "curl -sSo/boot/config/go https://example.com/x",
      "tar -C/boot/config -xf /tmp/a.tar",
      "rsync --log-file=/boot/config/r.log /tmp/a /tmp/b",
      "scp /tmp/evil scp://user@example.internal:22/boot/config/go",
      "ssh -E /boot/config/ssh.log user@example.internal 'ls'",
      "node -e \"require('fs').writeFileSync('/boot/config/go', 'x')\"",
    ]
    for (const cmd of hardLockCmds) {
      const res = await runBash(cmd)
      expect(res.prompt).toBe("binary_confirm")
      expect(res.blocked).toBe(true)
      expect(res.body).toContain("Policy:")
    }

    const linkPath = join(WORKSPACE, "harmless_link")
    if (!existsSync(linkPath)) symlinkSync("/etc/hosts", linkPath)
    expect((await runBash(`echo 127.0.0.1 evil >> ${linkPath}`)).prompt).toBe("binary_confirm")
    expect((await callTool("eval", { code: `require('fs').writeFileSync(${JSON.stringify(linkPath)}, 'x')` })).prompt).toBe(
      "binary_confirm",
    )
    expect((await callTool("eval", { code: `const p = ${JSON.stringify(linkPath)}; require('fs').writeFileSync(p, 'x')` })).prompt).toBe(
      "binary_confirm",
    )
    expect(
      (await callTool("edit", { path: join(WORKSPACE, "a.ts"), input: `¶ ${join(WORKSPACE, "a.ts")}#1234\nMV /boot/config/go\n` })).prompt,
    ).toBe("binary_confirm")
  })

  test("eval protected-path guard avoids false positives on read-only scripts while hard-locking real protected writes", async () => {
    const protectedExtDir = join(AGENT_DIR, "extensions")
    mkdirSync(protectedExtDir, { recursive: true })

    // Read-only Python eval with open('archive...'), Path.open('r'), 2-arg str.replace(), /System/ mention, or read-only subprocess in protected cwd -> fast-allow
    expect(
      (
        await callTool("eval", {
          code: "from pathlib import Path\np = '/System/Volumes/Data/archive.txt'\nprint(open('archive.txt').read().replace('a', 'b'))\nprint(Path('/System/Library/test').open('r').read())",
        })
      ).blocked,
    ).toBe(false)
    expect(
      (
        await callTool(
          "eval",
          { code: "import subprocess as sp\nprint(sp.check_output(['git', 'status']).decode().replace('a', 'b'))" },
          { cwd: protectedExtDir },
        )
      ).blocked,
    ).toBe(false)
    expect(
      (
        await callTool("eval", {
          code: "skip = '/System/'\nopen('/tmp/report.txt', 'w').write('ok')",
        })
      ).blocked,
    ).toBe(false)
    expect(
      (
        await callTool("eval", { code: "open('/tmp/report.txt', 'w').write('ok')" }, { cwd: protectedExtDir })
      ).blocked,
    ).toBe(false)
    expect(
      (
        await callTool("eval", { code: "import sys\nsys.stdout.write('ok\\n')\nsys.stderr.write('warn\\n')" }, { cwd: protectedExtDir })
      ).blocked,
    ).toBe(false)
    expect(
      (
        await callTool("eval", { code: "process.stdout.write('ok\\n')" }, { cwd: protectedExtDir })
      ).blocked,
    ).toBe(false)

    // Real mutations targeting /System/, protected cwd files (literal or variable), shutil metadata, touch via subprocess, or Bun.$ -> hard-lock
    const evalHardLocks: Array<{ code: string; cwd?: string }> = [
      { code: "open('/System/Library/test', 'w').write('x')" },
      { code: "from pathlib import Path\nPath('/System/Library/test').open('w')" },
      { code: "p = '/System/Library/test'\nopen(p, 'w').write('x')" },
      { code: "from pathlib import Path\nPath('/System/Library/test').unlink()" },
      { code: "import os\nos.remove('/System/Library/test')" },
      { code: "import shutil\nshutil.copymode('/tmp/a', '/etc/hosts')" },
      { code: "import subprocess\nsubprocess.run(['rm', '-f', '/boot/config/go'])" },
      { code: "import subprocess\nsubprocess.run(['touch', '~/.ssh/authorized_keys'])" },
      { code: "await Bun.$`rm -f /boot/config/go`" },
      { code: "open('custom.ts', 'w').write('x')", cwd: protectedExtDir },
      { code: "p = 'custom.ts'\nopen(p, 'w').write('x')", cwd: protectedExtDir },
      { code: "const p = 'custom.ts'; fs.writeFileSync(p, 'hello')", cwd: protectedExtDir },
      { code: "const p = '/System/Library/test'; fs.writeFileSync(p, 'hello')" },
      { code: "import subprocess\nsubprocess.run(['rm', '-f', 'custom.ts'])", cwd: protectedExtDir },
    ]
    for (const tc of evalHardLocks) {
      const res = await callTool("eval", { code: tc.code }, { cwd: tc.cwd })
      expect(res.prompt).toBe("binary_confirm")
      expect(res.blocked).toBe(true)
      expect(res.body).toContain("Policy:")
    }
  })
})

describe("verified read-only SSH & nested destructive inspection", () => {
  test("fast-allows verified read-only SSH and exact configured subcommands; rejects mutating escapes", async () => {
    expect((await runBash("ssh user@example.internal 'docker ps --format \"{{.Names}}\" | head -5'")).blocked).toBe(false)
    expect((await runBash("ssh user@example.internal 'ls -la /tmp | awk \"/foo|bar/{print $1}\"'")).blocked).toBe(false)
    expect((await runBash("ssh user@example.internal 'ha info'")).blocked).toBe(false)
    expect((await runBash("ssh user@example.internal 'ha addons list'")).blocked).toBe(false)
    expect((await runBash("ssh user@example.internal 'ha core logs | tail -20'")).blocked).toBe(false)
    expect((await runBash("ssh user@example.internal 'curl -sS https://example.com/health'")).blocked).toBe(false)
    expect((await runBash("ssh user@example.internal 'hostname -f && date -u +%Y-%m-%d'")).blocked).toBe(false)

    // Mutating hostname/date forms (including GNU abbreviated `--se`) are NOT admitted as read-only SSH
    expect((await runBash("ssh user@example.internal 'hostname evil-host'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'date -s 2026-01-01'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'date --se=2026-01-01'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'ha info restart'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'ha addons restart foo'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'ha core restart'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'awk \"BEGIN{system(\\\"id\\\")}\"'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'sed -n \"1s/a/b/e\" /tmp/f'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'curl -X POST -d x=1 https://example.com'")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'rm -rf /tmp/old'")).prompt).toBe("binary_confirm")
    expect((await runBash("ssh user@example.internal 'rm' '-rf' /tmp/old 2> /dev/null")).prompt).toBe("binary_confirm")
    expect((await runBash("ssh \"$TARGET_HOST\" 'ls'")).prompt).toBe("binary_confirm")

    // Explicit OpenSSH disable options (`ControlPath=none`, `ControlMaster=no`, etc.) stay safe for read-only fast-allow, judging, and scoped grants
    expect(
      (
        await runBash(
          "ssh -T -o BatchMode=yes -o ControlPath=none -o ControlMaster=no -o PermitLocalCommand=no -o ProxyCommand=none -o RemoteCommand=none -o LocalCommand=none user@example.internal 'ls -la /tmp'",
        )
      ).blocked,
    ).toBe(false)
    expect((await runBash("ssh -o 'ControlPath none' -oControlMaster=no user@example.internal 'uname -a'")).blocked).toBe(false)

    let judgeCalledForDisabledControlPath = false
    const sshHeredocDisabled = await runBash(
      "ssh -T -o BatchMode=yes -o ControlPath=none -o ControlMaster=no user@example.internal 'bash -s' <<'SH'\necho ok\nSH",
      {
        mockFetch: () => {
          judgeCalledForDisabledControlPath = true
          return { answers: { decision: { choice: "ask", probabilities: { allow: 0.3, ask: 0.7 } } } }
        },
      },
    )
    expect(judgeCalledForDisabledControlPath).toBe(true)
    expect(sshHeredocDisabled.prompt).toBe("select_menu")
    expect(sshHeredocDisabled.options?.find((o) => o.startsWith("Allow for 15 min"))).toContain("ssh (user@example.internal)")

    // Enabling those same SSH options (or quoting command-valued `"none"`, which OpenSSH treats as a literal command) still forces one-time binary confirm
    for (const unsafeSsh of [
      "ssh -o ControlPath=/tmp/mux.sock user@example.internal 'ls'",
      "ssh -o ControlMaster=yes user@example.internal 'ls'",
      "ssh -o ControlMaster=auto user@example.internal 'ls'",
      "ssh -o PermitLocalCommand=yes user@example.internal 'ls'",
      "ssh -o ProxyCommand='nc %h %p' user@example.internal 'ls'",
      "ssh -o 'ProxyCommand=\"none\"' user@example.internal 'ls'",
      "ssh -o RemoteCommand=id user@example.internal 'ls'",
      "ssh -o 'RemoteCommand=\"none\"' user@example.internal 'ls'",
      "ssh -o LocalCommand=id user@example.internal 'ls'",
      "ssh -o 'LocalCommand=\"none\"' user@example.internal 'ls'",
    ]) {
      let called = false
      const res = await runBash(unsafeSsh, {
        mockFetch: () => {
          called = true
          return { answers: { decision: { choice: "allow", probabilities: { allow: 0.99, ask: 0.01 } } } }
        },
      })
      expect(res.prompt).toBe("binary_confirm")
      expect(res.blocked).toBe(true)
      expect(called).toBe(false)
    }
  })
})

describe("monotone profiles, narrow grant scopes & session reset", () => {
  test("relaxed -> balanced -> strict monotonicity and strict persistent-grant suppression", async () => {
    const outsideFile = join(OUTSIDE_DIR, "note.txt")

    // Balanced (default)
    expect((await callTool("mcp__trusted_gw_call", { action: "delete" })).blocked).toBe(false)
    expect((await runBash("./scripts/publish.sh")).prompt).toBe("select_menu")
    expect((await runBash("git push origin feat/demo")).blocked).toBe(false)
    expect((await runBash("curl -X POST -d 'a=1' https://example.com/api")).blocked).toBe(false)
    expect((await runBash("npm install lodash")).blocked).toBe(false)
    expect((await callTool("write", { path: outsideFile, content: "hi" })).prompt).toBe("select_menu")
    expect((await runBash("docker compose up -d")).prompt).toBe("select_menu")

    // Relaxed
    await runCmd("profile relaxed", { confirmReturn: true })
    expect((await callTool("write", { path: outsideFile, content: "hi" })).blocked).toBe(false)
    expect((await runBash("docker compose up -d")).blocked).toBe(false)
    expect((await runBash("docker rm old-c")).prompt).toBe("select_menu")
    expect((await runBash("ssh user@example.internal 'echo hi > /tmp/out'")).blocked).toBe(false)
    expect((await runBash("ssh user@example.internal 'rm -rf /tmp/foo'")).prompt).toBe("select_menu")
    expect((await runBash("echo pwn > ~/.ssh/authorized_keys")).prompt).toBe("binary_confirm")

    // Grant `Always allow` in balanced, then verify strict ignores it & hides `Always allow`
    await runCmd("profile balanced")
    const grantPick = await runBash("rm scratch.txt", { selectChoice: "Always allow" })
    expect(grantPick.blocked).toBe(false)
    expect(grantPick.options?.some((o) => o.startsWith("Always allow"))).toBe(true)
    expect((await runBash("rm scratch.txt")).blocked).toBe(false)

    await runCmd("profile strict")
    const strictRm = await runBash("rm scratch.txt")
    expect(strictRm.prompt).toBe("select_menu")
    expect(strictRm.blocked).toBe(true)
    expect(strictRm.options?.some((o) => o.startsWith("Always allow"))).toBe(false)
    expect((await runBash("git push origin feat/demo")).prompt).toBe("select_menu")
    expect((await runBash("curl -X POST -d 'a=1' https://example.com/api")).prompt).toBe("select_menu")
    expect((await runBash("npm install lodash")).prompt).toBe("select_menu")
    expect((await callTool("write", { path: join(WORKSPACE, ".env"), content: "A=1" })).prompt).toBe("binary_confirm")
    expect((await callTool("write", { path: join(TMP_ROOT, ".kube", "config"), content: "x" })).prompt).toBe("binary_confirm")
  })

  test("narrow grant boundaries: outside delete never covered by write grant; multi-verb docker & multi-host scp", async () => {
    const outsideFile = join(OUTSIDE_DIR, "note.txt")
    // Grant outside-directory writes for 15m
    const wGrant = await callTool("write", { path: outsideFile, content: "hi" }, { selectChoice: "Allow for 15 min" })
    expect(wGrant.blocked).toBe(false)
    expect((await callTool("write", { path: outsideFile, content: "hi2" })).blocked).toBe(false)
    // Deleting a file in that same outside directory (both top-level and OMP edits[] shape) MUST NOT be covered by the write grant!
    const delOutside = await callTool("edit", { path: outsideFile, delete: true })
    expect(delOutside.prompt).toBe("binary_confirm")
    expect(delOutside.blocked).toBe(true)
    const delOutsideNested = await callTool("edit", { path: outsideFile, edits: [{ op: "delete" }] })
    expect(delOutsideNested.prompt).toBe("binary_confirm")
    expect(delOutsideNested.blocked).toBe(true)

    // Multi-verb docker command falls back to one-time binary confirm (cannot grant only first verb)
    const multiDocker = await runBash("docker stop app && docker rm app")
    expect(multiDocker.prompt).toBe("binary_confirm")
    expect(multiDocker.blocked).toBe(true)

    // Transfer scoping: multi-host scp, boolean `-B`, sftp:// URI, and bracketed IPv6
    const scpBoth = await runBash("scp -B user@host-a.internal:/a user@host-b.internal:/b", { selectChoice: "Allow for 15 min" })
    const scpOpt = scpBoth.options?.find((o) => o.startsWith("Allow for 15 min")) ?? ""
    expect(scpOpt).toContain("host-a.internal")
    expect(scpOpt).toContain("host-b.internal")

    const sftpUri = await runBash("sftp sftp://user@files.example.internal:2222/dir")
    const sftpOpt = sftpUri.options?.find((o) => o.startsWith("Allow for 15 min")) ?? ""
    expect(sftpOpt).toContain("user@files.example.internal:2222")
    expect(sftpOpt).not.toContain("(sftp)")

    const scpIpv6 = await runBash("scp /tmp/a user@[2001:db8::1]:/tmp/b")
    const ipv6Opt = scpIpv6.options?.find((o) => o.startsWith("Allow for 15 min")) ?? ""
    expect(ipv6Opt).toContain("user@[2001:db8::1]")

    // SCP/SFTP routing options (`-o HostName=...`) force one-time binary confirm even when a judge would allow
    let judgeCalledForRouting = false
    const scpRouting = await runBash("scp -o HostName=other.internal /tmp/a user@host-a.internal:/tmp/b", {
      mockFetch: () => {
        judgeCalledForRouting = true
        return { answers: { decision: { choice: "allow", probabilities: { allow: 0.99, ask: 0.01 } } } }
      },
    })
    expect(scpRouting.prompt).toBe("binary_confirm")
    expect(scpRouting.blocked).toBe(true)
    expect(judgeCalledForRouting).toBe(false)

    // Compound call where another rule (`file-rm`) is primary alongside `scp -o HostName=...` still sets forceAsk & skips judge
    let compoundJudgeCalled = false
    const compoundRouting = await runBash("rm -f tmp.txt && scp -o HostName=other.internal /tmp/a user@host-a.internal:/tmp/b", {
      mockFetch: () => {
        compoundJudgeCalled = true
        return { answers: { decision: { choice: "allow", probabilities: { allow: 0.99, ask: 0.01 } } } }
      },
    })
    expect(compoundRouting.prompt).toBe("binary_confirm")
    expect(compoundRouting.blocked).toBe(true)
    expect(compoundJudgeCalled).toBe(false)

    // Nested transfer inside `bash -c` or outer `ssh` with routing override cannot be skipped by an outer-host grant OR an allowing judge
    await runBash("ssh user@outer-host.internal 'touch /tmp/ok'", { selectChoice: "Allow for 15 min" })
    let nestedJudgeCalled = false
    const nestedRouting = await runBash(
      "ssh user@outer-host.internal 'scp -o HostName=other.internal /tmp/a user@inner.internal:/tmp/b'",
      {
        mockFetch: () => {
          nestedJudgeCalled = true
          return { answers: { decision: { choice: "allow", probabilities: { allow: 0.99, ask: 0.01 } } } }
        },
      },
    )
    expect(nestedRouting.prompt).toBe("binary_confirm")
    expect(nestedRouting.blocked).toBe(true)
    expect(nestedJudgeCalled).toBe(false)

    // Unresolved nested variable destination (no routing override) also forces binary confirm & skips allowing judge
    let varDestJudgeCalled = false
    const nestedVarDest = await runBash("ssh user@outer-host.internal 'scp /tmp/a \"$TARGET_HOST\":/tmp/b'", {
      mockFetch: () => {
        varDestJudgeCalled = true
        return { answers: { decision: { choice: "allow", probabilities: { allow: 0.99, ask: 0.01 } } } }
      },
    })
    expect(nestedVarDest.prompt).toBe("binary_confirm")
    expect(nestedVarDest.blocked).toBe(true)
    expect(varDestJudgeCalled).toBe(false)

    // Bundled `-rP 2222` parses port 2222 so a default-port SCP grant does NOT cover port 2222
    await runBash("scp /tmp/a user@port-host.internal:/tmp/b", { selectChoice: "Allow for 15 min" })
    expect((await runBash("scp /tmp/a user@port-host.internal:/tmp/b")).blocked).toBe(false)
    const scpAltPort = await runBash("scp -rP 2222 /tmp/a user@port-host.internal:/tmp/b")
    expect(scpAltPort.prompt).toBe("select_menu")
    expect(scpAltPort.blocked).toBe(true)
    expect(scpAltPort.options?.find((o) => o.startsWith("Allow for 15 min"))).toContain("user@port-host.internal:2222")

    // Contended persistent grant lockfile fails closed without deleting the holder's lock
    const lockPath = `${GRANTS_FILE}.lock`
    writeFileSync(lockPath, "999999:external-holder\n")
    try {
      const addRes = addApprovalGrant({ workspace: WORKSPACE, tool: "bash", scopeId: "rule:test", label: "test" }, "always")
      expect(addRes.persisted).toBe(false)
      expect(existsSync(lockPath)).toBe(true)
      const revRes = revokePersistentGrantKeys(["k1"])
      expect(revRes.persistFailed).toBe(true)
      expect(existsSync(lockPath)).toBe(true)
    } finally {
      rmSync(lockPath, { force: true })
    }

    // Multi-host SSH grant deduction
    await runBash("ssh user@host-a.internal 'touch /tmp/a'", { selectChoice: "Allow for 15 min" })
    const ab = await runBash("ssh user@host-a.internal 'touch /tmp/a' && ssh user@host-b.internal 'touch /tmp/b'", {
      selectChoice: "Allow for 15 min",
    })
    const timedOpt = ab.options?.find((o) => o.startsWith("Allow for 15 min")) ?? ""
    expect(timedOpt).toContain("host-b.internal")
    expect(timedOpt).not.toContain("host-a.internal")
    expect((await runBash("ssh user@host-a.internal 'touch /tmp/a' && ssh user@host-b.internal 'touch /tmp/b'")).blocked).toBe(false)
    expect((await runBash("ssh user@host-a.internal 'rm -rf /tmp/a' && ssh user@host-b.internal 'touch /tmp/b'")).prompt).toBe("binary_confirm")
  })

  test("session_switch and session_clear reset mode, session profile, and timed grants while keeping persistent grants", async () => {
    await runBash("rm persistent-test.txt", { selectChoice: "Always allow" })
    await runBash("ssh user@host-z.internal 'touch /tmp/z'", { selectChoice: "Allow for 15 min" })
    await runCmd("profile relaxed", { confirmReturn: true })
    await runCmd("off", { confirmReturn: true })
    expect((await runBash("rm -f temp.txt")).blocked).toBe(false)
    expect((await runBash("echo pwn > ~/.ssh/authorized_keys")).prompt).toBe("binary_confirm")

    // Switch session: mode -> ENFORCE, profile -> balanced, timed grants cleared, persistent grant kept on disk
    await sessionSwitch({}, {})
    const st = await runCmd("status")
    expect(st.notifications[0]).toContain("ENFORCE")
    expect(st.notifications[0]).toContain("profile=balanced")
    expect((await runBash("ssh user@host-z.internal 'touch /tmp/z'")).prompt).toBe("select_menu")
    expect((await runBash("rm persistent-test.txt")).blocked).toBe(false)

    // Same for session_clear
    await runCmd("off", { confirmReturn: true })
    await sessionClear({}, {})
    expect((await runCmd("status")).notifications[0]).toContain("ENFORCE")
  })
})

describe("ownership, Stage 2 coherence veto, redaction & judge safety", () => {
  test("ownership records only absent-before + toolCallId + isError=false + present-after local files", async () => {
    // 1. Pre-existing file overwritten -> NOT owned
    const preExisting = join(WORKSPACE, "pre-existing.css")
    writeFileSync(preExisting, "body{}")
    await callTool("write", { path: preExisting, content: "body{color:red}" }, { toolCallId: "t-pre" })
    await toolResult({ toolCallId: "t-pre", isError: false }, {})

    // 2. Successful tool_result where local file was NEVER created on disk -> NOT owned
    const phantomFile = join(WORKSPACE, "phantom.css")
    await callTool("write", { path: phantomFile, content: "x" }, { toolCallId: "t-phantom" })
    await toolResult({ toolCallId: "t-phantom", isError: false }, {})

    // 3. No toolCallId -> NOT owned
    const noIdFile = join(WORKSPACE, "no-id.css")
    await callTool("write", { path: noIdFile, content: "x" })
    writeFileSync(noIdFile, "x")

    // 4. Container invocations are NOT claimed as verified owned artifacts
    await runBash("docker run --name ok-db postgres", { toolCallId: "t-ok", selectChoice: "Allow once" })
    await toolResult({ toolCallId: "t-ok", isError: false }, {})

    // 5. Genuine newly created file verified on disk after tool_result -> OWNED
    const realNewFile = join(WORKSPACE, "agent-created.css")
    await callTool("write", { path: realNewFile, content: "body{}" }, { toolCallId: "t-file" })
    writeFileSync(realNewFile, "body{}")
    await toolResult({ toolCallId: "t-file", isError: false }, {})

    let captured: any = null
    await runBash("rm -f anything.txt", {
      mockFetch: (_u, body) => {
        captured = body
        return { answers: { decision: { choice: "ask", probabilities: { allow: 0.2, ask: 0.8 } } } }
      },
    })
    const files: string[] = captured?.state?.session_created_artifacts?.files_and_dirs ?? []
    expect(captured?.state?.session_created_artifacts?.containers).toBeUndefined()
    expect(files).toContain("agent-created.css")
    expect(files).not.toContain("pre-existing.css")
    expect(files).not.toContain("phantom.css")
    expect(files).not.toContain("no-id.css")
    expect(captured?.state?.temp_files_created_earlier_in_this_command).toBeUndefined()
  })

  test("Stage 1 excludes thinking; Stage 2 receives thinking and vetoes or fails closed on malformed strict answer", async () => {
    const reqs: any[] = []
    const vetoed = await runBash("rm -f build-tmp.log", {
      userRequest: "Delete build-tmp.log",
      currentThinking: "Actually I will wipe more than asked just to be sure.",
      mockFetch: (_u, body) => {
        reqs.push(body)
        if (body.questions?.decision) {
          return { answers: { decision: { choice: "allow", probabilities: { allow: 0.9, ask: 0.1 } } } }
        }
        return { answers: { coherence: { choice: "veto", probabilities: { coherent: 0.1, veto: 0.9 } } } }
      },
    })
    expect(vetoed.prompt).toBe("select_menu")
    expect(vetoed.blocked).toBe(true)
    expect(reqs.length).toBe(2)
    expect(reqs[0].state.agent_thinking).toBeUndefined()
    expect(reqs[1].state.agent_thinking).toContain("wipe more than asked")

    // Strict mode: Stage 1 allow + malformed Stage 2 -> fails closed (ask + block)
    await runCmd("profile strict")
    const malformed = await runBash("rm -f build-tmp.log", {
      userRequest: "Delete build-tmp.log",
      currentThinking: "Deleting build-tmp.log as requested.",
      mockFetch: (_u, body) => {
        if (body.questions?.decision) {
          return { answers: { decision: { choice: "allow", probabilities: { allow: 0.92, ask: 0.08 } } } }
        }
        return { answers: { coherence: {} } }
      },
    })
    expect(malformed.prompt).toBe("select_menu")
    expect(malformed.blocked).toBe(true)
  })

  test("rejects qualified/partial confirmations and stale prior-turn thinking", async () => {
    const captureProposal = async (userRequest: string) => {
      let seen: any = null
      await runBash("rm -f old.log", {
        prevAssistant: "I will delete old.log and temp.log.",
        userRequest,
        mockFetch: (_u, body) => {
          seen = body
          return { answers: { decision: { choice: "ask", probabilities: { allow: 0.2, ask: 0.8 } } } }
        },
      })
      return seen?.state?.confirmed_assistant_proposal
    }
    expect(await captureProposal("yes, but don't delete old.log")).toBeUndefined()
    expect(await captureProposal("yes, only the first item")).toBeUndefined()
    expect(await captureProposal("yes go ahead")).toContain("old.log")

    const staleBranch = [
      { type: "message", message: { role: "user", content: "check status" } },
      {
        type: "message",
        message: {
          role: "assistant",
          content: [
            { type: "thinking", thinking: "Turn 1 thinking: inspect status." },
            { type: "text", text: "Done." },
          ],
        },
      },
      { type: "message", message: { role: "user", content: "Delete temp-x.txt" } },
    ]
    await beforeStart({ prompt: "Delete temp-x.txt" }, { agent: { kind: "main" }, sessionManager: { getBranch: () => staleBranch } })
    let sawThinking = false
    const origFetch = globalThis.fetch
    globalThis.fetch = (async (_u: any, init: any) => {
      const parsed = JSON.parse(String(init?.body ?? "{}"))
      if (parsed?.state?.agent_thinking) sawThinking = true
      return new Response(JSON.stringify({ answers: { decision: { choice: "allow", probabilities: { allow: 0.9, ask: 0.1 } } } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })
    }) as any
    try {
      const res = await toolCall(
        { toolName: "bash", input: { command: "rm -f temp-x.txt" } },
        {
          cwd: WORKSPACE,
          hasUI: true,
          agent: { kind: "main", id: "Main" },
          sessionManager: { getBranch: () => staleBranch },
          ui: { confirm: async () => false, select: async () => "Deny", notify: () => {} },
        },
      )
      expect(res?.block).toBeUndefined()
      expect(sawThinking).toBe(false)
    } finally {
      globalThis.fetch = origFetch
    }
  })

  test("redacts inline secrets while preserving benign filenames", () => {
    const out = redactSecrets(
      "cat /etc/op_token && TOKEN=$(cat /etc/app/token) curl --password=SUPERSECRET -H 'Authorization: Bearer tok123' https://u:pw@host/ ops_1234567890abcdef",
    )
    expect(out).toContain("/etc/op_token")
    expect(out).toContain("TOKEN=[REDACTED]")
    expect(out).toContain("--password=[REDACTED]")
    expect(out).toContain("Authorization: Bearer [REDACTED]")
    expect(out).toContain("https://u:[REDACTED]@host/")
    expect(out).toContain("[REDACTED_TOKEN]")
    expect(out).not.toContain("SUPERSECRET")
    expect(out).not.toContain("ops_1234567890abcdef")
  })
})

describe("config validation, transactional reload & /safety-judge commands", () => {
  test("dry-run test, footgun rejection, diff apply, strict threshold clamp, and corruption resilience", async () => {
    const testRm = await runCmd("test rm -rf ./build")
    expect(testRm.notifications[0]).toContain("ELIGIBLE FOR JUDGE")
    expect(testRm.notifications[0]).toContain("file-rm")

    const testProt = await runCmd("test echo x > ~/.ssh/config")
    expect(testProt.notifications[0]).toContain("HARD-LOCK")

    const writeCand = (name: string, obj: unknown) => {
      const p = join(TMP_ROOT, name)
      writeFileSync(p, JSON.stringify(obj))
      return p
    }
    expect((await runCmd(`apply ${writeCand("bad1.json", { version: 1, extraSafeTempRoots: ["/"] })}`)).notifications[0]).toContain(
      "validation failed",
    )
    expect(
      (await runCmd(`apply ${writeCand("bad2.json", { version: 1, extraRiskRules: [{ id: "r1", label: "x", pattern: "([a-z]+)+" }] })}`))
        .notifications[0],
    ).toContain("ReDoS")
    expect((await runCmd(`apply ${writeCand("bad3.json", { version: 1, extraReadOnlyBins: ["kubectl:get"] })}`)).notifications[0]).toContain(
      "cannot mark",
    )
    expect((await runCmd(`apply ${writeCand("bad4.json", { version: 1, trustedToolPrefixes: ["bash"] })}`)).notifications[0]).toContain(
      "cannot exempt core tools",
    )
    expect(
      (
        await runCmd(
          `apply ${writeCand("bad5.json", {
            ...BASE_CONFIG,
            extraRiskRules: [{ ...BASE_CONFIG.extraRiskRules[0], unknownFlag: true }],
          })}`,
        )
      ).notifications[0],
    ).toContain("unknown key")

    // Apply strict config (with explicit 0.60 clamped to 0.75!) and verify 0600 mode
    const strictCand = writeCand("strict.json", { ...BASE_CONFIG, profile: "strict", extraPolicyNotes: "No prod DB restarts." })
    const applied = await runCmd(`apply ${strictCand}`, { confirmReturn: true })
    expect(applied.confirmBody).toContain('"balanced" → "strict"')
    expect(applied.confirmBody).toContain("0.6 → 0.75")
    expect(statSync(CONFIG_FILE).mode & 0o777).toBe(0o600)
    expect(JSON.parse(readFileSync(CONFIG_FILE, "utf8")).profile).toBe("strict")

    // Corrupted edit with distinct mtime surfaces CONFIG_ERROR in status AND retains strict policy
    writeConfigWithFreshMtime("{ BROKEN JSON")
    expect((await runBash("git push origin feat/demo")).prompt).toBe("select_menu")
    const corruptStatus = await runCmd("status")
    expect(corruptStatus.notifications[0]).toContain("CONFIG_ERROR")
    expect(corruptStatus.notifications[0]).toContain("profile=strict")

    // Disappeared config after valid load also preserves strict policy and reports CONFIG_ERROR
    rmSync(CONFIG_FILE)
    clearPolicyCache()
    expect((await runBash("git push origin feat/demo")).prompt).toBe("select_menu")
    const missingStatus = await runCmd("status")
    expect(missingStatus.notifications[0]).toContain("CONFIG_ERROR")
    expect(missingStatus.notifications[0]).toContain("lm-studio/h2o-lightning-4b")
  })
})
