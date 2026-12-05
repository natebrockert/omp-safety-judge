// Target-aware protected-path & symlink scanner with sequential cd/variable taint tracking.
import { basename, isAbsolute } from "node:path"
import { getActivePolicy, isProtectedPath } from "./config.ts"
import {
  collectNestedExecutableScripts,
  extractCommandSubstitutions,
  extractShellStringsFromCode,
  extractSshAndShSubcommands,
  normalizeBashForScan,
  parseCommandTokens,
  parseSshCommandWords,
  skipLeadingWrappers,
  splitShellStatements,
  stripHeredocBodies,
  stripSingleQuotedRegions,
} from "./shell.ts"
import { resolveLexical, resolveRealTarget } from "./paths.ts"
import {
  BASH_CWD_MUTATES_PAT,
  EVAL_MUTATES_PAT,
  PATH_RETURNING_CMDS,
  PROTECTED_DIRECT_MUTATOR_PAT,
  PROTECTED_INLINE_INTERP_PAT,
  PROTECTED_PIPE_SINK_PAT,
  PROTECTED_TEXT_PAT,
} from "./profiles.ts"
import type { ShellWord } from "./types.ts"

export function stripRemoteUriPrefix(target: string): string {
  // Handle `scp://user@host:22/boot/config` or `user@host:/boot/config`
  const uri = target.match(/^[a-z][a-z0-9+.-]*:\/\/[^/]+(\/.*)$/i)
  if (uri) return uri[1]
  const colon = target.match(/^[^/\s][^:\s]*:(.+)$/)
  if (colon) return colon[1]
  return target
}

export function classifyProtectedToken(text: string, policy = getActivePolicy()): string | null {
  const normalizedTarget = stripRemoteUriPrefix(text.trim())
  const candidates = [text, normalizedTarget, normalizeBashForScan(text), normalizeBashForScan(normalizedTarget)]
  for (const s of candidates) {
    const m = PROTECTED_TEXT_PAT.exec(s)
    if (m) {
      const hit = m[0].trim().replace(/^['"`=(:]+/, "")
      if (/safety-judge/i.test(hit)) return hit
      if (/\.omp/i.test(hit)) return "~/.omp"
      if (/\.ssh/i.test(hit)) return "~/.ssh"
      if (/\.gnupg/i.test(hit)) return "~/.gnupg"
      if (/\.aws/i.test(hit)) return "~/.aws"
      if (/\.git\/hooks/i.test(hit)) return ".git/hooks"
      if (/\.git\/config/i.test(hit)) return ".git/config"
      if (/\/(?:private\/)?etc\//i.test(hit)) return "/etc/"
      if (/\/System\//i.test(hit)) return "/System/"
      return hit
    }
    for (const p of policy.profile.extraProtectedPaths) {
      if (p.pattern.test(s)) return p.label
    }
    for (const ep of policy.extraProtected) {
      if (ep.tokenPat.test(s) || ep.pathPat.test(s)) return ep.label
    }
  }
  return null
}

export function describeProtectedMatch(
  text: string,
  protectedVars: Map<string, string>,
  localCwd?: string,
  isRemote = false,
): string | null {
  const direct = classifyProtectedToken(text)
  if (direct) return direct

  // Check real/symlink path resolution for local concrete path operands (catches symlinks pointing into protected trees)
  if (!isRemote && localCwd) {
    const trimmed = text.trim()
    if (trimmed && !/[\s$*?;|&<>`]/.test(trimmed) && !trimmed.startsWith("-")) {
      if (isProtectedPath(trimmed, localCwd)) {
        const real = resolveRealTarget(trimmed, localCwd)
        return classifyProtectedToken(real) ?? real
      }
    }
  }

  // O(1) lookup for variable references outside single quotes (avoids per-variable RegExp construction)
  if (protectedVars.size > 0 && text.includes("$")) {
    const expandable = stripSingleQuotedRegions(text)
    for (const m of expandable.matchAll(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?:[^}]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g)) {
      const name = m[1] ?? m[2]
      const label = name ? protectedVars.get(name) : undefined
      if (label) return `$${name} (${label})`
    }
  }
  return null
}

export function updateProtectedVarFromSeg(
  seg: string,
  protectedVars: Map<string, string>,
  localCwd?: string,
  isRemote = false,
): void {
  const m = seg.match(/^(?:export\s+|local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/)
  if (!m) return
  const varName = m[1]
  const rhs = m[2].trim()
  // Command substitutions like `TOKEN=$(cat /etc/app/token)` or `$(</etc/app/token)`
  // hold file contents, NOT a path to `/boot/`. Only treat `$()` as a path var when invoking a path-returning command.
  if (/^(?:["']?\$\(|["']?`)/.test(rhs)) {
    const inner = rhs.replace(/^["']?(?:\$\(|`)/, "").replace(/(?:\)|`)["']?$/, "").trim()
    if (inner.startsWith("<")) {
      protectedVars.delete(varName)
      return
    }
    const firstWord = basename(inner.split(/\s+/)[0] ?? "")
    if (!PATH_RETURNING_CMDS.has(firstWord)) {
      protectedVars.delete(varName)
      return
    }
  }
  const hit = describeProtectedMatch(rhs, protectedVars, localCwd, isRemote)
  if (hit) {
    protectedVars.set(varName, hit)
  } else {
    // Reassigning a variable to a non-protected path clears previous taint sequentially
    protectedVars.delete(varName)
  }
}

export function extractCopyDestArgs(
  words: ShellWord[],
  cmdIdx: number,
  bin: string,
): { dests: string[]; extraWrites: string[]; dryRun: boolean } {
  const targets: string[] = []
  const extraWrites: string[] = []
  const positionals: string[] = []
  let dryRun = false
  const valFlags =
    bin === "scp"
      ? new Set(["-c", "-F", "-i", "-J", "-l", "-o", "-P", "-S"])
      : bin === "rsync"
        ? new Set([
            "-e",
            "--rsh",
            "--exclude",
            "--include",
            "--exclude-from",
            "--include-from",
            "--compare-dest",
            "--copy-dest",
            "--link-dest",
            "--backup-dir",
            "--suffix",
            "--bwlimit",
            "--chmod",
            "--chown",
            "--out-format",
            "--files-from",
          ])
        : new Set(["-t", "--target-directory", "-S", "--suffix"])

  let pastDoubleDash = false
  for (let i = cmdIdx + 1; i < words.length; i++) {
    const w = words[i].unquoted
    if (!pastDoubleDash && w === "--") {
      pastDoubleDash = true
      continue
    }
    if (!pastDoubleDash && w.startsWith("-")) {
      if (bin === "rsync") {
        if (w === "-n" || w === "--dry-run" || (/^-[a-zA-Z]+$/.test(w) && w.includes("n"))) {
          dryRun = true
        }
        if (w === "--log-file" && i + 1 < words.length) {
          extraWrites.push(words[++i].unquoted)
          continue
        }
        if (w.startsWith("--log-file=")) {
          extraWrites.push(w.slice("--log-file=".length))
          continue
        }
        if (valFlags.has(w) && i + 1 < words.length) {
          i++
        }
        continue
      }
      // Only `cp` supports GNU `-t` / `--target-directory` (NOT `rsync -t` which is `--times`!)
      if (bin === "cp") {
        if ((w === "-t" || w === "--target-directory") && i + 1 < words.length) {
          targets.push(words[++i].unquoted)
          continue
        }
        if (w.startsWith("-t") && w.length > 2) {
          targets.push(w.slice(2))
          continue
        }
        if (w.startsWith("--target-directory=")) {
          targets.push(w.slice("--target-directory=".length))
          continue
        }
      }
      if (valFlags.has(w) && i + 1 < words.length) {
        i++
      }
      continue
    }
    positionals.push(w)
  }
  if (targets.length > 0) return { dests: targets, extraWrites, dryRun }
  // 1-operand rsync is a read-only listing, not a write
  if (bin === "rsync" && positionals.length < 2) return { dests: [], extraWrites, dryRun }
  if (positionals.length >= 2) return { dests: [positionals[positionals.length - 1]], extraWrites, dryRun }
  return { dests: positionals, extraWrites, dryRun }
}

export function checkSegmentIsCwdMutation(seg: string): boolean {
  const { words, redirectTargets } = parseCommandTokens(seg)
  if (redirectTargets.length > 0) return true
  const cmdIdx = skipLeadingWrappers(words)
  if (cmdIdx >= words.length) return false
  const bin = basename(words[cmdIdx].unquoted).toLowerCase()
  const rest = words.slice(cmdIdx + 1).map((w) => w.unquoted)

  if (bin === "tar") {
    const isList = rest.some((w) => /^-[a-zA-Z]*t/.test(w) || w === "--list")
    const isWrite = rest.some(
      (w) => /^-[a-zA-Z]*[xcru]/.test(w) || /^[xcru][a-zA-Z]*$/.test(w) || ["--extract", "--get", "--create", "--append", "--update"].includes(w),
    )
    return isWrite && !isList
  }
  if (bin === "git") {
    const sub = rest.find((w) => !w.startsWith("-"))
    if (sub === "diff" || sub === "show" || sub === "log") {
      return rest.some((w) => w === "--output" || w.startsWith("--output=") || w === "--ext-diff")
    }
    if (sub === "config") {
      return !rest.some((w) => ["--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin"].includes(w))
    }
  }
  if (bin === "curl") {
    return rest.some(
      (w) =>
        w === "-o" ||
        w === "-O" ||
        w === "--output" ||
        w === "--remote-name" ||
        w.startsWith("--output=") ||
        /^-[a-zA-Z]*[oO]/.test(w),
    )
  }
  if (bin === "wget") {
    // wget downloads to cwd by default unless explicitly sent to stdout (`-O -`)
    const toStdout = rest.some((w, idx) => (w === "-O" && rest[idx + 1] === "-") || w === "-O-" || w === "--output-document=-")
    return !toStdout
  }
  if (BASH_CWD_MUTATES_PAT.test(seg)) return true
  if (PROTECTED_INLINE_INTERP_PAT.test(seg) && EVAL_MUTATES_PAT.test(seg)) return true
  return false
}

export function checkSegmentProtectedMutation(
  seg: string,
  protectedVars: Map<string, string>,
  localCwd: string | undefined,
  isRemote: boolean,
  cwdIsProtected: boolean,
  cwdLabel: string,
): { target: string; detail: string } | null {
  const { words, redirectTargets } = parseCommandTokens(seg)

  // 1. Unquoted redirect (> / >> / >| / &>) directly targeting a protected path (or relative path inside protected cwd)
  for (const redirTarget of redirectTargets) {
    const hit = describeProtectedMatch(redirTarget, protectedVars, localCwd, isRemote)
    if (hit) return { target: hit, detail: "redirect" }
    if (cwdIsProtected && !isAbsolute(redirTarget) && !redirTarget.startsWith("~/")) {
      return { target: cwdLabel, detail: "redirect in protected dir" }
    }
  }

  const cmdIdx = skipLeadingWrappers(words)
  if (cmdIdx >= words.length) return null
  const bin = basename(words[cmdIdx].unquoted).toLowerCase()
  const rest = words.slice(cmdIdx + 1).map((w) => w.unquoted)

  // 1b. Relative/local mutation inside a protected working directory (including after in-script `cd`)
  if (cwdIsProtected && checkSegmentIsCwdMutation(seg)) {
    return { target: cwdLabel, detail: `${bin || "mutation"} in protected dir` }
  }

  // 2. ssh -E <logfile> writes locally to logfile
  if (bin === "ssh") {
    const parsed = parseSshCommandWords(words, cmdIdx)
    if (parsed.logFile) {
      const hit = describeProtectedMatch(parsed.logFile, protectedVars, localCwd, isRemote)
      if (hit) return { target: hit, detail: "ssh -E log" }
    }
    return null
  }

  // 3. dd of=<protected> and uniq <in> <protected-out>
  if (bin === "dd") {
    for (const w of rest) {
      if (w.startsWith("of=")) {
        const hit = describeProtectedMatch(w.slice(3), protectedVars, localCwd, isRemote)
        if (hit) return { target: hit, detail: "dd of=" }
      }
    }
    return null
  }
  if (bin === "uniq") {
    const positionals: string[] = []
    let pastDD = false
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i]
      if (!pastDD && w === "--") {
        pastDD = true
        continue
      }
      if (!pastDD && w.startsWith("-") && w !== "-") {
        if (["-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"].includes(w) && i + 1 < rest.length) i++
        continue
      }
      positionals.push(w)
    }
    if (positionals.length >= 2) {
      const hit = describeProtectedMatch(positionals[1], protectedVars, localCwd, isRemote)
      if (hit) return { target: hit, detail: "uniq output" }
    }
    return null
  }

  // 4. curl / wget ONLY when writing output to a protected file/dir (handles separated, `--opt=`, and attached `-o/path` / `-sSo/path`)
  if (bin === "curl" || bin === "wget") {
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i]
      let dest: string | undefined
      if (bin === "curl") {
        if (w === "-o" || w === "--output") dest = rest[i + 1]
        else if (w.startsWith("--output=")) dest = w.slice("--output=".length)
        else {
          const att = w.match(/^-[a-zA-Z]*o(.+)$/)
          if (att) dest = att[1]
        }
      } else {
        if (w === "-O" || w === "--output-document" || w === "-P" || w === "--directory-prefix") dest = rest[i + 1]
        else if (w.startsWith("--output-document=")) dest = w.slice("--output-document=".length)
        else if (w.startsWith("--directory-prefix=")) dest = w.slice("--directory-prefix=".length)
        else {
          const att = w.match(/^-[a-zA-Z]*[OP](.+)$/)
          if (att) dest = att[1]
        }
      }
      if (dest) {
        const hit = describeProtectedMatch(dest, protectedVars, localCwd, isRemote)
        if (hit) return { target: hit, detail: `${bin} output` }
      }
    }
    return null
  }

  // 5. tar / unzip extracting or writing archive into a protected path (supports attached `-C/dir`, `--directory=/dir`, old-style `xf`, `--file=/path`)
  if (bin === "tar") {
    const isExtract = rest.some(
      (w, idx) => /^-[a-zA-Z]*x/.test(w) || (idx === 0 && /^[a-zA-Z]*x[a-zA-Z]*$/.test(w)) || w === "--extract" || w === "--get",
    )
    const isCreate = rest.some(
      (w, idx) =>
        /^-[a-zA-Z]*[cru]/.test(w) ||
        (idx === 0 && /^[a-zA-Z]*[cru][a-zA-Z]*$/.test(w)) ||
        ["--create", "--append", "--update"].includes(w),
    )
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i]
      if (isExtract) {
        let dir: string | undefined
        if (w === "-C" || w === "--directory") dir = rest[i + 1]
        else if (w.startsWith("--directory=")) dir = w.slice("--directory=".length)
        else if (w.startsWith("-C") && w.length > 2) dir = w.slice(2)
        if (dir) {
          const hit = describeProtectedMatch(dir, protectedVars, localCwd, isRemote)
          if (hit) return { target: hit, detail: "tar extract" }
        }
      }
      if (isCreate) {
        let fileArg: string | undefined
        if (/^-[a-zA-Z]*f$/.test(w) || (i === 0 && /^[a-zA-Z]*f$/.test(w)) || w === "--file") fileArg = rest[i + 1]
        else if (w.startsWith("--file=")) fileArg = w.slice("--file=".length)
        else {
          const att = w.match(/^-[a-zA-Z]*f(.+)$/)
          if (att) fileArg = att[1]
        }
        if (fileArg) {
          const hit = describeProtectedMatch(fileArg, protectedVars, localCwd, isRemote)
          if (hit) return { target: hit, detail: "tar write" }
        }
      }
    }
    return null
  }
  if (bin === "unzip") {
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i]
      const dir = w === "-d" ? rest[i + 1] : w.startsWith("-d") && w.length > 2 ? w.slice(2) : undefined
      if (dir) {
        const hit = describeProtectedMatch(dir, protectedVars, localCwd, isRemote)
        if (hit) return { target: hit, detail: "unzip extract" }
      }
    }
    return null
  }

  // 6. git diff/show/log --output=<protected> and mutating `git config`
  if (bin === "git") {
    const sub = rest.find((w) => !w.startsWith("-"))
    for (let i = 0; i < rest.length; i++) {
      const w = rest[i]
      const outPath = w === "--output" ? rest[i + 1] : w.startsWith("--output=") ? w.slice("--output=".length) : undefined
      if (outPath) {
        const hit = describeProtectedMatch(outPath, protectedVars, localCwd, isRemote)
        if (hit) return { target: hit, detail: `git ${sub ?? ""} --output` }
      }
    }
    if (sub === "config") {
      const isReadOnlyConfig = rest.some((w) => ["--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin"].includes(w))
      if (!isReadOnlyConfig) {
        const hit = describeProtectedMatch(seg, protectedVars, localCwd, isRemote)
        if (hit) return { target: hit, detail: "git config" }
      }
      return null
    }
  }

  // 7. cp / scp / rsync dispatched on parsed `bin` (handles quoted `'cp'` and `sudo -u root cp`)
  if (bin === "cp" || bin === "scp" || bin === "rsync") {
    const { dests, extraWrites, dryRun } = extractCopyDestArgs(words, cmdIdx, bin)
    for (const w of extraWrites) {
      const hit = describeProtectedMatch(w, protectedVars, localCwd, isRemote)
      if (hit) return { target: hit, detail: `${bin} log-file` }
    }
    if (dryRun) return null
    if (bin === "rsync" && rest.includes("--remove-source-files")) {
      const hit = describeProtectedMatch(seg, protectedVars, localCwd, isRemote)
      if (hit) return { target: hit, detail: "rsync --remove-source-files" }
    }
    for (const d of dests) {
      const hit = describeProtectedMatch(d, protectedVars, localCwd, isRemote)
      if (hit) return { target: hit, detail: `${bin} destination` }
    }
    return null
  }

  // 8. Direct file-mutating commands in this segment (rm, mv, tee, install, chmod, chown, sed -i, etc.)
  const normSeg = normalizeBashForScan(seg)
  if (PROTECTED_DIRECT_MUTATOR_PAT.test(seg) || PROTECTED_DIRECT_MUTATOR_PAT.test(normSeg)) {
    const hit = describeProtectedMatch(seg, protectedVars, localCwd, isRemote)
    if (hit) return { target: hit, detail: bin || "mutation" }
    // Also check each positional operand against local symlink realpath resolution
    if (!isRemote && localCwd) {
      for (const arg of rest) {
        if (arg.startsWith("-")) continue
        const realHit = describeProtectedMatch(arg, protectedVars, localCwd, false)
        if (realHit) return { target: realHit, detail: bin || "mutation" }
      }
    }
  }

  // 9. Inline interpreter (python/node/bun/ruby/perl/php/osascript) performing a file mutation on a protected path
  if (PROTECTED_INLINE_INTERP_PAT.test(seg) && EVAL_MUTATES_PAT.test(seg)) {
    const hit = describeProtectedMatch(seg, protectedVars, localCwd, isRemote)
    if (hit) return { target: hit, detail: `${bin} script mutation` }
    if (!isRemote && localCwd) {
      for (const lit of extractShellStringsFromCode(seg).split(/\r?\n/)) {
        const realHit = describeProtectedMatch(lit, protectedVars, localCwd, false)
        if (realHit) return { target: realHit, detail: `${bin} script mutation` }
      }
    }
  }

  return null
}

export function findProtectedMutationInScript(
  script: string,
  inheritedVars: Map<string, string> = new Map(),
  initialCwd?: string,
  isRemote = false,
  depth = 0,
): { target: string; detail: string } | null {
  if (depth > 2) {
    // Fail closed at excessive nesting depth if any protected path is mentioned
    const hit = describeProtectedMatch(script, inheritedVars, initialCwd, isRemote)
    if (hit) return { target: hit, detail: "deeply nested script" }
    return null
  }

  const { outer, execBodies, expandingBodies } = stripHeredocBodies(script)
  const pipelines = splitShellStatements(outer)
  const vars = new Map(inheritedVars)
  let curCwd = initialCwd
  let cwdIsProtected = Boolean(
    curCwd && (isRemote ? classifyProtectedToken(curCwd) !== null : isProtectedPath(curCwd, curCwd)),
  )
  let cwdLabel = curCwd ? (classifyProtectedToken(curCwd) ?? curCwd) : ""

  for (const pipe of pipelines) {
    for (const seg of pipe) {
      // Update sequential variable state and in-script `cd` directory state in command order
      updateProtectedVarFromSeg(seg, vars, curCwd, isRemote)

      const { words } = parseCommandTokens(seg)
      const cmdIdx = skipLeadingWrappers(words)
      if (cmdIdx < words.length) {
        const bin = basename(words[cmdIdx].unquoted)
        if (bin === "cd" || bin === "pushd") {
          const targetArg = words.slice(cmdIdx + 1).find((w) => !w.unquoted.startsWith("-") || w.unquoted === "-")?.unquoted
          if (targetArg && targetArg !== "-") {
            const varHit = describeProtectedMatch(targetArg, vars, curCwd, isRemote)
            if (isRemote) {
              curCwd = targetArg.startsWith("/") ? targetArg : curCwd ? `${curCwd.replace(/\/+$/, "")}/${targetArg}` : targetArg
              const label = varHit ?? classifyProtectedToken(curCwd)
              cwdIsProtected = label !== null
              cwdLabel = label ?? curCwd
            } else if (curCwd) {
              const nextCwd = resolveLexical(targetArg, curCwd)
              curCwd = nextCwd
              cwdIsProtected = varHit !== null || isProtectedPath(nextCwd, curCwd)
              cwdLabel = varHit ?? classifyProtectedToken(resolveRealTarget(nextCwd, curCwd)) ?? nextCwd
            }
          }
        }
      }

      const segHit = checkSegmentProtectedMutation(seg, vars, curCwd, isRemote, cwdIsProtected, cwdLabel)
      if (segHit) return segHit
    }

    // Pipeline-level sinks like `echo /boot/x | xargs rm` or `echo 'rm /boot/x' | bash`
    if (pipe.length > 1 && pipe.some((seg) => PROTECTED_PIPE_SINK_PAT.test(seg))) {
      const joinedPipe = pipe.join(" | ")
      const hit = describeProtectedMatch(joinedPipe, vars, curCwd, isRemote)
      if (hit) {
        const hasMutator =
          PROTECTED_DIRECT_MUTATOR_PAT.test(joinedPipe) ||
          /\b(?:cp|scp|rsync)\b/i.test(joinedPipe) ||
          pipe.some((seg) => parseCommandTokens(seg).redirectTargets.length > 0) ||
          /\bxargs\b[^|]*\b(?:rm|unlink|mv|cp|tee|install|ln|chmod|chown|chflags|truncate|shred)\b/i.test(joinedPipe)
        if (hasMutator) return { target: hit, detail: "piped mutation" }
      }
      // Also parse quoted stdin literals piped into bash/sh/eval (e.g., `echo 'echo x > /boot/y' | bash`)
      const shellSink = pipe.some((seg) => /^\s*(?:\/[\w./-]*\/)?(?:(?:ba|z|da)?sh|eval)\b/.test(seg))
      if (shellSink) {
        for (const upstream of pipe.slice(0, -1)) {
          for (const lit of extractShellStringsFromCode(upstream).split(/\r?\n/)) {
            if (!lit.trim()) continue
            const innerHit = findProtectedMutationInScript(lit, vars, curCwd, isRemote, depth + 1)
            if (innerHit) return innerHit
          }
        }
      }
    }
  }

  // Inspect command substitutions in outer script AND in unquoted expanding heredocs (`cat <<EOF\n$(rm /boot/...)\nEOF`)
  for (const sub of extractCommandSubstitutions(outer)) {
    const hit = findProtectedMutationInScript(sub, vars, curCwd, isRemote, depth + 1)
    if (hit) return hit
  }
  for (const expBody of expandingBodies) {
    for (const sub of extractCommandSubstitutions(expBody)) {
      const hit = findProtectedMutationInScript(sub, vars, curCwd, isRemote, depth + 1)
      if (hit) return hit
    }
  }

  // Inspect nested SSH remote commands and `bash -c` / `sh -c` scripts
  const { sshRemote, shDashC } = extractSshAndShSubcommands(outer)
  for (const inner of shDashC) {
    const hit = findProtectedMutationInScript(inner, vars, curCwd, isRemote, depth + 1)
    if (hit) return hit
  }
  for (const inner of sshRemote) {
    const hit = findProtectedMutationInScript(inner, new Map(), undefined, true, depth + 1)
    if (hit) return hit
  }

  // Inspect shell/interpreter heredoc bodies (remote if outer line invokes ssh)
  const heredocIsRemote = /\bssh\b/.test(outer)
  for (const body of execBodies) {
    const hit = findProtectedMutationInScript(body, heredocIsRemote ? new Map() : vars, heredocIsRemote ? undefined : curCwd, heredocIsRemote || isRemote, depth + 1)
    if (hit) return hit
  }

  return null
}

export function hasEffectiveCwdMutation(cmd: string): boolean {
  const { outer, execBodies } = stripHeredocBodies(cmd)
  const all = [outer, ...execBodies]
  for (const src of all) {
    for (const pipe of splitShellStatements(src)) {
      for (const seg of pipe) {
        if (checkSegmentIsCwdMutation(seg)) return true
      }
    }
  }
  return false
}
