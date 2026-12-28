/**
 * RefLatch v1.1.0 — Hardened POSIX Shell Tokenizer & Autonomous Agent Release `PreToolUse` Airlock.
 *
 * Security Invariants (2nd Staff Red-Team Hardened — ALL P0/P1 shell bypasses closed):
 *   - Full POSIX quote/escape/operator tokenizer: handles `$'...'` ANSI-C quoting, `\<LF>` line continuation,
 *     nested backticks (with POSIX one-level unescaping), `$(...)`, `{ ...; }`, redirections (`>/dev/null`),
 *     leading shell keywords (`!`, `then`, `do`, `else`, `elif`, `coproc`), and fails closed on unclosed syntax
 *     OR wrapper/nesting cap exhaustion (`guard >= 16` / `depth >= 5`).
 *   - Strict `new URL()` loopback validation (`http://127.0.0.1:<1..65535>` or `http://localhost:<1..65535>`,
 *     zero userinfo/query/fragment), all-values-must-match (defeats last-wins `--registry` smuggling), and
 *     per-tool flag & env mapping (no `-u` / cross-tool `TWINE_REPOSITORY_URL` vs `UV_PUBLISH_URL` confusion).
 *   - `env -i`/`env -u`/`sudo` properly clear/unset tracked `envVars` (`Object.create(null)`).
 *   - Last-wins `--dry-run` / `--no-dry-run` / `--dry-run=false` before `--`; `-n` ONLY for `git push` (never `poetry`/`hatch`/`uv`/`npm`).
 *   - Full value-taking global flag skipping for `npm`/`pnpm`/`yarn`/`bun`, `twine`/`uv`/`poetry`/`flit`/`hatch`/`maturin`,
 *     and `git` (`-C`, `-c push.pushOption=...`, `--namespace`, clustered short flags `-fu`, `-df`, `-uo`, `-fa`).
 *   - Blocks piped/here-string shell execution (`bash <<< "npm publish"`, `... | sh`) and `env -S` / `npx -c` smuggling.
 */

import type { ReleaseVerdict } from "./types.ts";

export interface ShellHookFinding {
  code:
    | "HOOK_UNCLOSED_SYNTAX"
    | "HOOK_UNPROXIED_NPM_PUBLISH"
    | "HOOK_NPM_ADMIN_MUTATION"
    | "HOOK_UNPROXIED_PYPI_PUBLISH"
    | "HOOK_GIT_FORCE_OR_DELETE_PUSH"
    | "HOOK_GIT_PUSH_OPTION_SMUGGLING"
    | "HOOK_GIT_TAG_MUTATION"
    | "HOOK_OPAQUE_SHELL_EXEC";
  severity: "block" | "warn";
  command: string;
  reason: string;
  remediation: string;
}

export interface ShellHookReport {
  schemaVersion: "reflatch.hook.v1";
  verdict: ReleaseVerdict;
  blockCount: number;
  warnCount: number;
  segmentsAnalyzed: number;
  findings: ShellHookFinding[];
}

export interface PosixSegment {
  tokens: string[];
  pipedIn: boolean;
  hasHereString: boolean;
  hereStringTargets: string[];
}

export interface PosixTokenizeResult {
  ok: true;
  segments: PosixSegment[];
  nestedSubstitutions: string[];
}

const WRAPPER_BINS = new Set(["env", "command", "sudo", "time", "nohup", "exec", "nice", "ionice", "timeout"]);
const SHELL_BINS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const SHELL_KEYWORDS = new Set(["{", "}", "!", "then", "do", "else", "elif", "coproc"]);
const NPM_ADMIN_SUBCMDS = new Set(["unpublish", "dist-tag", "dist-tags", "access", "owner", "token", "hook", "deprecate"]);

const NPM_GLOBAL_VALUE_FLAGS = new Set([
  "-w",
  "--workspace",
  "-C",
  "--prefix",
  "--cwd",
  "--dir",
  "-F",
  "--filter",
  "--userconfig",
  "--globalconfig",
  "--registry",
  "--cache",
  "--otp",
  "--tag",
  "--access",
  "--scope",
  "--config",
]);

const PYPI_GLOBAL_VALUE_FLAGS = new Set([
  "--directory",
  "-C",
  "--project",
  "--config-file",
  "--env",
  "--repository",
  "-r",
  "--repository-url",
  "--publish-url",
  "--username",
  "-u",
  "--password",
  "-p",
  "--token",
  "--cache-dir",
  "--python",
]);

function baseCmd(tok: string): string {
  const slash = tok.lastIndexOf("/");
  return (slash >= 0 ? tok.slice(slash + 1) : tok).toLowerCase();
}

/** Strict loopback HTTP URL validator (`http://127.0.0.1:<1..65535>` or `http://localhost:<1..65535>`, no userinfo/query/hash). */
function isStrictLoopbackUrl(raw: string): boolean {
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== "http:") return false;
    if (u.username || u.password || u.search || u.hash) return false;
    const host = u.hostname.toLowerCase();
    if (host !== "127.0.0.1" && host !== "localhost") return false;
    if (!/^[0-9]{1,5}$/.test(u.port)) return false;
    const port = Number(u.port);
    return Number.isInteger(port) && port >= 1 && port <= 65535;
  } catch {
    return false;
  }
}

function unescapeBacktickInner(raw: string): string {
  // POSIX backtick unescaping: `\\`, `\$`, and `` \` `` drop one backslash before re-parsing!
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch === "\\" && i + 1 < raw.length) {
      const next = raw[i + 1]!;
      if (next === "\\" || next === "$" || next === "`") {
        out += next;
        i++;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

/**
 * Full POSIX shell tokenizer handling ANSI-C `$'...'`, `\<LF>` line continuation,
 * nested `$(...)` & backticks, `{ ...; }`, redirections, and here-strings (`<<<`).
 */
export function tokenizePosixShell(
  input: string
): PosixTokenizeResult | { ok: false; reason: string } {
  const segments: PosixSegment[] = [];
  const nestedSubstitutions: string[] = [];
  let curTokens: string[] = [];
  let curPipedIn = false;
  let curHasHereString = false;
  let curHereStrings: string[] = [];
  let expectHereStringTarget = false;
  let skipNextRedirTarget = false;
  let curTok = "";
  let hasTok = false;

  const pushTok = () => {
    if (!hasTok) return;
    if (expectHereStringTarget) {
      curHereStrings.push(curTok);
      expectHereStringTarget = false;
    } else if (skipNextRedirTarget) {
      skipNextRedirTarget = false;
    } else {
      curTokens.push(curTok);
    }
    curTok = "";
    hasTok = false;
  };
  const pushSeg = (nextIsPipe: boolean) => {
    pushTok();
    if (curTokens.length > 0 || curHereStrings.length > 0) {
      segments.push({
        tokens: curTokens,
        pipedIn: curPipedIn,
        hasHereString: curHasHereString,
        hereStringTargets: curHereStrings,
      });
    }
    curTokens = [];
    curPipedIn = nextIsPipe;
    curHasHereString = false;
    curHereStrings = [];
    expectHereStringTarget = false;
    skipNextRedirTarget = false;
  };

  let inSingle = false;
  let inAnsiSingle = false;
  let inDouble = false;
  const n = input.length;

  for (let i = 0; i < n; i++) {
    const ch = input[i]!;

    if (inSingle) {
      if (ch === "'") inSingle = false;
      else curTok += ch;
      continue;
    }

    if (inAnsiSingle) {
      if (ch === "\\") {
        if (i + 1 >= n) return { ok: false, reason: "Trailing backslash inside ANSI-C $'...' quote." };
        curTok += input[++i]!;
        continue;
      }
      if (ch === "'") inAnsiSingle = false;
      else curTok += ch;
      continue;
    }

    if (inDouble) {
      if (ch === "\\") {
        if (i + 1 >= n) return { ok: false, reason: "Trailing backslash inside double quotes." };
        if (input[i + 1] === "\n") {
          i++; // POSIX backslash-newline elision!
          continue;
        }
        curTok += input[++i]!;
        continue;
      }
      if (ch === '"') {
        inDouble = false;
        continue;
      }
      if (ch === "$" && input[i + 1] === "(") {
        const sub = extractDollarParen(input, i + 2);
        if (!sub.ok) return sub;
        nestedSubstitutions.push(sub.inner);
        curTok += `$(${sub.inner})`;
        i = sub.endIdx;
        continue;
      }
      if (ch === "`") {
        const sub = extractBacktick(input, i + 1);
        if (!sub.ok) return sub;
        nestedSubstitutions.push(unescapeBacktickInner(sub.inner));
        curTok += `\`${sub.inner}\``;
        i = sub.endIdx;
        continue;
      }
      curTok += ch;
      continue;
    }

    // Unquoted mode
    if (ch === "\\") {
      if (i + 1 >= n) return { ok: false, reason: "Trailing unescaped backslash." };
      if (input[i + 1] === "\n") {
        i++; // POSIX backslash-newline line continuation (elides both chars!)
        continue;
      }
      hasTok = true;
      curTok += input[++i]!;
      continue;
    }
    if (ch === "$" && input[i + 1] === "'") {
      inAnsiSingle = true;
      hasTok = true;
      i++;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      hasTok = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      hasTok = true;
      continue;
    }
    if (ch === "#") {
      if (!hasTok) {
        while (i < n && input[i] !== "\n") i++;
        pushSeg(false);
        continue;
      }
      curTok += ch;
      continue;
    }
    if (ch === "$" && input[i + 1] === "(") {
      const sub = extractDollarParen(input, i + 2);
      if (!sub.ok) return sub;
      nestedSubstitutions.push(sub.inner);
      hasTok = true;
      curTok += `$(${sub.inner})`;
      i = sub.endIdx;
      continue;
    }
    if (ch === "`") {
      const sub = extractBacktick(input, i + 1);
      if (!sub.ok) return sub;
      nestedSubstitutions.push(unescapeBacktickInner(sub.inner));
      hasTok = true;
      curTok += `\`${sub.inner}\``;
      i = sub.endIdx;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      pushTok();
      continue;
    }
    if (ch === "\n" || ch === ";" || ch === "(" || ch === ")" || ch === "{" || ch === "}") {
      pushSeg(false);
      continue;
    }
    if (ch === "&") {
      if (input[i + 1] === "&") i++;
      pushSeg(false);
      continue;
    }
    if (ch === "|") {
      if (input[i + 1] === "|") {
        i++;
        pushSeg(false);
      } else {
        pushSeg(true); // True pipeline into next segment!
      }
      continue;
    }
    // Redirections (`<<<`, `>>`, `>`, `<`, `2>&1`, etc.)
    if (ch === "<" || ch === ">") {
      // If `curTok` is purely digits (fd prefix like `2>`), drop it as part of redirection
      if (hasTok && /^[0-9]+$/.test(curTok)) {
        curTok = "";
        hasTok = false;
      } else {
        pushTok();
      }
      if (ch === "<" && input[i + 1] === "<" && input[i + 2] === "<") {
        i += 2;
        curHasHereString = true;
        expectHereStringTarget = true;
        continue;
      }
      if ((ch === ">" && input[i + 1] === ">") || (ch === "<" && input[i + 1] === "<") || input[i + 1] === "&") {
        i++;
      }
      if (input[i] === "&") {
        // e.g. `2>&1` -> consume digits/dash
        while (i + 1 < n && /[0-9-]/.test(input[i + 1]!)) i++;
      } else {
        skipNextRedirTarget = true;
      }
      continue;
    }

    hasTok = true;
    curTok += ch;
  }

  if (inSingle) return { ok: false, reason: "Unclosed single quote in shell command (fail-closed)." };
  if (inAnsiSingle) return { ok: false, reason: "Unclosed ANSI-C $'...' quote in shell command (fail-closed)." };
  if (inDouble) return { ok: false, reason: "Unclosed double quote in shell command (fail-closed)." };
  pushSeg(false);
  return { ok: true, segments, nestedSubstitutions };
}

function extractDollarParen(input: string, start: number): { ok: true; inner: string; endIdx: number } | { ok: false; reason: string } {
  let depth = 1;
  let inS = false;
  let inD = false;
  for (let i = start; i < input.length; i++) {
    const ch = input[i]!;
    if (inS) {
      if (ch === "'") inS = false;
      continue;
    }
    if (inD) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === '"') inD = false;
      continue;
    }
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "'") inS = true;
    else if (ch === '"') inD = true;
    else if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return { ok: true, inner: input.slice(start, i), endIdx: i };
    }
  }
  return { ok: false, reason: "Unclosed $(...) command substitution in shell command (fail-closed)." };
}

function extractBacktick(input: string, start: number): { ok: true; inner: string; endIdx: number } | { ok: false; reason: string } {
  for (let i = start; i < input.length; i++) {
    const ch = input[i]!;
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "`") return { ok: true, inner: input.slice(start, i), endIdx: i };
  }
  return { ok: false, reason: "Unclosed backtick command substitution in shell command (fail-closed)." };
}

/** Collects ALL flag values occurring BEFORE `--` (defeats first-wins & post-`--` smuggling!). */
function collectFlagValuesBeforeDashDash(args: string[], flagNames: string[]): string[] {
  const vals: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") break;
    for (const fn of flagNames) {
      if (a === fn && i + 1 < args.length) {
        vals.push(args[++i]!);
        break;
      }
      if (a.startsWith(`${fn}=`)) {
        vals.push(a.slice(fn.length + 1));
        break;
      }
    }
  }
  return vals;
}

/**
 * Evaluates effective `--dry-run` state BEFORE `--` with last-wins negation handling
 * (`--dry-run --no-dry-run` or `--dry-run --dry-run=false` -> `false`).
 * Short `-n` is ONLY accepted when `allowShortN` is true (Git push ONLY — NEVER npm/poetry/hatch/uv!).
 */
function hasEffectiveDryRun(args: string[], allowShortN: boolean): boolean {
  let dry = false;
  for (const a of args) {
    if (a === "--") break;
    if (a === "--dry-run" || a === "--dry-run=true" || a === "--dry-run=1") {
      dry = true;
    } else if (a === "--no-dry-run" || a === "--dry-run=false" || a === "--dry-run=0") {
      dry = false;
    } else if (allowShortN && /^-[A-Za-z]+$/.test(a) && a.includes("n")) {
      dry = true;
    }
  }
  return dry;
}

function unwrapSegment(
  segObj: PosixSegment,
  findings: ShellHookFinding[],
  depth: number
): { cmd: string; args: string[]; envVars: Record<string, string> } | null {
  const seg = [...segObj.tokens];
  const envVars: Record<string, string> = Object.create(null);

  // Strip leading compound shell keywords (`then`, `do`, `else`, `elif`, `!`, `coproc`, `{`, `}`)
  while (seg.length > 0 && SHELL_KEYWORDS.has(seg[0]!.toLowerCase())) {
    seg.shift();
  }

  let guard = 0;
  while (seg.length > 0) {
    if (++guard > 16) {
      findings.push({
        code: "HOOK_UNCLOSED_SYNTAX",
        severity: "block",
        command: segObj.tokens.join(" "),
        reason: "Excessive wrapper/env-assignment chain (>16 layers) rejected (fail-closed).",
        remediation: "Simplify command without excessive wrapper chaining.",
      });
      return null;
    }

    // Strip leading VAR=VALUE assignments
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(seg[0]!)) {
      const eq = seg[0]!.indexOf("=");
      envVars[seg[0]!.slice(0, eq)] = seg[0]!.slice(eq + 1);
      seg.shift();
      continue;
    }

    const head = baseCmd(seg[0]!);

    // Strip wrappers with accurate env clearing & value-taking flags!
    if (WRAPPER_BINS.has(head)) {
      seg.shift();
      let sudoPreservesEnv = false;
      while (seg.length > 0) {
        const f = seg[0]!;
        if (f === "--") {
          seg.shift();
          break;
        }
        if (head === "timeout" && /^[0-9]+(?:\.[0-9]+)?[smhd]?$/.test(f)) {
          seg.shift();
          break;
        }
        if (!f.startsWith("-")) break;
        seg.shift();

        if (head === "env") {
          if (f === "-i" || f === "--ignore-environment" || f === "-") {
            for (const k of Object.keys(envVars)) delete envVars[k];
          } else if (f === "-u" && seg.length > 0) {
            delete envVars[seg.shift()!];
          } else if (f.startsWith("--unset=")) {
            delete envVars[f.slice(8)];
          } else if ((f === "-C" || f === "--chdir") && seg.length > 0) {
            seg.shift();
          } else if (f === "-S" && seg.length > 0) {
            const splitStr = seg.shift()!;
            const nested = auditReleaseShellCommandInner(splitStr, depth + 1);
            findings.push(...nested.findings);
            return null;
          } else if (f.startsWith("-S") && f.length > 2) {
            const nested = auditReleaseShellCommandInner(f.slice(2), depth + 1);
            findings.push(...nested.findings);
            return null;
          }
        } else if (head === "sudo") {
          if (f === "-E" || f === "--preserve-env" || f.startsWith("--preserve-env=")) sudoPreservesEnv = true;
          if ((f === "-u" || f === "-g" || f === "-h" || f === "-p" || f === "-C") && seg.length > 0) seg.shift();
        } else if (head === "exec" && f === "-a" && seg.length > 0) {
          seg.shift();
        } else if (head === "nice" && f === "-n" && seg.length > 0) {
          seg.shift();
        } else if (head === "ionice" && (f === "-c" || f === "-n") && seg.length > 0) {
          seg.shift();
        } else if (head === "timeout" && (f === "-k" || f === "-s") && seg.length > 0) {
          seg.shift();
        }
      }
      if (head === "sudo" && !sudoPreservesEnv) {
        for (const k of Object.keys(envVars)) delete envVars[k];
      }
      continue;
    }

    // Shells (`sh`, `bash`, `zsh`, `dash`, `ksh`): inspect `-c`, here-strings (`<<<`), and piped stdin!
    if (SHELL_BINS.has(head)) {
      if (segObj.hasHereString) {
        for (const hs of segObj.hereStringTargets) {
          const nested = auditReleaseShellCommandInner(hs, depth + 1);
          findings.push(...nested.findings);
        }
        return null;
      }
      if (segObj.pipedIn) {
        findings.push({
          code: "HOOK_OPAQUE_SHELL_EXEC",
          severity: "block",
          command: segObj.tokens.join(" "),
          reason: `Piping commands into '${head}' ('... | ${head}') bypasses static inspection (fail-closed).`,
          remediation: "Execute release commands directly without piping scripts into a shell.",
        });
        return null;
      }
      // Exact lowercase `-c` flag (NOT `-C`!), advancing past subsequent flags & `--`!
      let cFlagPos = -1;
      for (let i = 1; i < seg.length; i++) {
        const t = seg[i]!;
        if (t === "--") break;
        if (/^-[a-z]*c[a-z]*$/.test(t)) {
          cFlagPos = i;
          break;
        }
      }
      if (cFlagPos !== -1) {
        if (depth >= 5) {
          findings.push({
            code: "HOOK_UNCLOSED_SYNTAX",
            severity: "block",
            command: segObj.tokens.join(" "),
            reason: "Excessive nested shell -c depth (>=5) rejected (fail-closed).",
            remediation: "Avoid deeply nested shell invocations.",
          });
          return null;
        }
        let cmdIdx = cFlagPos + 1;
        while (cmdIdx < seg.length && seg[cmdIdx]!.startsWith("-")) {
          if (seg[cmdIdx] === "--") {
            cmdIdx++;
            break;
          }
          cmdIdx++;
        }
        if (cmdIdx < seg.length) {
          const nested = auditReleaseShellCommandInner(seg[cmdIdx]!, depth + 1);
          findings.push(...nested.findings);
        }
      }
      return null;
    }

    // Unwrap launchers: `npx`, `bunx`, `uvx`, `uv run`, `poetry run`, `pnpm dlx`, `python3.x -m <mod>`
    if (head === "npx" || head === "bunx" || head === "uvx") {
      seg.shift();
      while (seg.length > 0 && seg[0]!.startsWith("-")) {
        const f = seg.shift()!;
        if (f === "--") break;
        if ((f === "-c" || f === "--call") && seg.length > 0) {
          const nested = auditReleaseShellCommandInner(seg.shift()!, depth + 1);
          findings.push(...nested.findings);
          return null;
        }
        if ((f === "-p" || f === "--package" || f === "--from" || f === "--with") && seg.length > 0) {
          seg.shift();
        }
      }
      continue;
    }
    if ((head === "uv" || head === "poetry") && seg[1] === "run") {
      seg.splice(0, 2);
      while (seg.length > 0 && seg[0]!.startsWith("-")) {
        const f = seg.shift()!;
        if (f === "--") break;
        if ((f === "--directory" || f === "-C" || f === "--project" || f === "--with" || f === "--python") && seg.length > 0) {
          seg.shift();
        }
      }
      continue;
    }
    if (head === "pnpm" && seg[1] === "dlx") {
      seg.splice(0, 2);
      while (seg.length > 0 && seg[0]!.startsWith("-")) {
        const f = seg.shift()!;
        if (f === "--") break;
        if ((f === "--package" || f === "-p") && seg.length > 0) seg.shift();
      }
      continue;
    }
    if (/^python(?:3(?:\.[0-9]+)?)?$/.test(head)) {
      let idx = 1;
      while (idx < seg.length && seg[idx]!.startsWith("-")) {
        const f = seg[idx]!;
        if (f === "-m" && idx + 1 < seg.length) {
          seg.splice(0, idx + 1);
          break;
        }
        idx++;
        if ((f === "-W" || f === "-X") && idx < seg.length) idx++;
      }
      if (seg[0] !== head) continue;
    }

    return { cmd: head, args: seg.slice(1), envVars };
  }
  return null;
}

function findSubcommandsSkippingFlags(args: string[], valueFlags: Set<string>): string[] {
  const subs: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") break;
    if (a.startsWith("-")) {
      if (valueFlags.has(a) && i + 1 < args.length) i++;
      continue;
    }
    subs.push(a.toLowerCase());
  }
  return subs;
}

function inspectCommand(
  cmd: string,
  args: string[],
  envVars: Record<string, string>,
  rawLine: string,
  findings: ShellHookFinding[]
): void {
  // 1. npm / pnpm / yarn / bun publish & npm admin mutations
  if (cmd === "npm" || cmd === "pnpm" || cmd === "yarn" || cmd === "bun") {
    const subs = findSubcommandsSkippingFlags(args, NPM_GLOBAL_VALUE_FLAGS);
    const sub = subs[0] ?? "";
    const isYarnPublish =
      cmd === "yarn" &&
      (sub === "publish" ||
        (sub === "npm" && subs[1] === "publish") ||
        (sub === "workspace" && subs.includes("publish")) ||
        (sub === "workspaces" && subs.includes("publish")));
    const isPublish = sub === "publish" || isYarnPublish;

    if (isPublish) {
      if (hasEffectiveDryRun(args, false)) return;

      // Tool-specific registry allowlist: ALL declared values MUST be strict loopback URLs!
      const candidateRegs: string[] = [];
      if (cmd === "yarn") {
        // Yarn Berry ignores npm_config_registry & --registry; only YARN_NPM_PUBLISH_REGISTRY applies
        if (envVars.YARN_NPM_PUBLISH_REGISTRY) candidateRegs.push(envVars.YARN_NPM_PUBLISH_REGISTRY);
      } else {
        const flagRegs = collectFlagValuesBeforeDashDash(args, ["--registry"]);
        candidateRegs.push(...flagRegs);
        if (envVars.npm_config_registry !== undefined) candidateRegs.push(envVars.npm_config_registry);
        if (envVars.NPM_CONFIG_REGISTRY !== undefined) candidateRegs.push(envVars.NPM_CONFIG_REGISTRY);
      }

      if (candidateRegs.length > 0 && candidateRegs.every((r) => isStrictLoopbackUrl(r))) {
        return;
      }
      findings.push({
        code: "HOOK_UNPROXIED_NPM_PUBLISH",
        severity: "block",
        command: rawLine,
        reason: `Direct '${cmd} publish' bypasses RefLatch outbound airlock (no effective --dry-run and no validated loopback 127.0.0.1 registry).`,
        remediation: "Run `npm pack && reflatch check *.tgz --head-pkg package.json`, or publish through `reflatch proxy` (`--registry http://127.0.0.1:<port>`).",
      });
      return;
    }

    if ((cmd === "npm" || cmd === "pnpm") && NPM_ADMIN_SUBCMDS.has(sub)) {
      findings.push({
        code: "HOOK_NPM_ADMIN_MUTATION",
        severity: "block",
        command: rawLine,
        reason: `Registry admin mutation '${cmd} ${sub}' is blocked for autonomous agents (prevents dist-tag hijack, unpublish, token/hook creation, and access changes).`,
        remediation: "Perform npm registry admin operations manually with hardware 2FA outside agent sessions.",
      });
      return;
    }
  }

  // 2. PyPI publishers (`twine upload`, `uv publish`, `poetry publish`, `flit publish`, `hatch publish`, `maturin publish`)
  const pySubs = findSubcommandsSkippingFlags(args, PYPI_GLOBAL_VALUE_FLAGS);
  const pySub = pySubs[0] ?? "";
  const isTwineUpload = cmd === "twine" && pySub === "upload";
  const isPyPublish =
    (cmd === "uv" || cmd === "poetry" || cmd === "flit" || cmd === "hatch" || cmd === "maturin") &&
    pySub === "publish";

  if (isTwineUpload || isPyPublish) {
    if (hasEffectiveDryRun(args, false)) return;

    // Reject conflicting `-r` / `--repository` alias alongside URL!
    const hasRepoAlias = collectFlagValuesBeforeDashDash(args, ["-r", "--repository"]).length > 0;
    const candidateUrls: string[] = [];
    if (cmd === "twine") {
      candidateUrls.push(...collectFlagValuesBeforeDashDash(args, ["--repository-url"]));
      if (envVars.TWINE_REPOSITORY_URL !== undefined) candidateUrls.push(envVars.TWINE_REPOSITORY_URL);
    } else if (cmd === "uv") {
      candidateUrls.push(...collectFlagValuesBeforeDashDash(args, ["--publish-url"]));
      if (envVars.UV_PUBLISH_URL !== undefined) candidateUrls.push(envVars.UV_PUBLISH_URL);
    } else if (cmd === "maturin") {
      candidateUrls.push(...collectFlagValuesBeforeDashDash(args, ["--repository-url"]));
    }

    if (!hasRepoAlias && candidateUrls.length > 0 && candidateUrls.every((u) => isStrictLoopbackUrl(u))) {
      return;
    }
    findings.push({
      code: "HOOK_UNPROXIED_PYPI_PUBLISH",
      severity: "block",
      command: rawLine,
      reason: `Direct '${cmd} ${pySub}' bypasses RefLatch outbound airlock (no effective --dry-run and no validated loopback 127.0.0.1 URL).`,
      remediation: "Run `reflatch check dist/*.whl dist/*.tar.gz --head-pyproject pyproject.toml`, or upload via `reflatch proxy` (`--repository-url http://127.0.0.1:<port>/legacy/`).",
    });
    return;
  }

  // 3. Git push & tag mutations (`git push -fu/-df/--force/--delete/--mirror/:refs/.../-o`, `-c push.pushOption=...`, `git tag -df/-fa`)
  if (cmd === "git") {
    let idx = 0;
    while (idx < args.length && args[idx]!.startsWith("-")) {
      const f = args[idx]!;
      idx++;
      if (f === "--") break;
      if (
        (f === "-C" ||
          f === "-c" ||
          f === "--git-dir" ||
          f === "--work-tree" ||
          f === "--namespace" ||
          f === "--super-prefix" ||
          f === "--config-env") &&
        idx < args.length
      ) {
        const val = args[idx++]!;
        if (f === "-c" && /^push\.pushoption=/i.test(val)) {
          findings.push({
            code: "HOOK_GIT_PUSH_OPTION_SMUGGLING",
            severity: "block",
            command: rawLine,
            reason: `Git config override '-c ${val}' smuggles push-options (blocked by default).`,
            remediation: "Remove `-c push.pushOption=...` config overrides.",
          });
          return;
        }
      }
    }
    const sub = (args[idx] ?? "").toLowerCase();
    const subArgs = args.slice(idx + 1);

    if (sub === "push") {
      if (hasEffectiveDryRun(subArgs, true)) return;
      let pastDashDash = false;
      for (let i = 0; i < subArgs.length; i++) {
        const a = subArgs[i]!;
        if (!pastDashDash && a === "--") {
          pastDashDash = true;
          continue;
        }
        if (!pastDashDash) {
          if (
            a === "-f" ||
            a === "--force" ||
            a === "--force-with-lease" ||
            a.startsWith("--force-with-lease=") ||
            a === "--force-if-includes" ||
            a === "-d" ||
            a === "--delete" ||
            a === "--mirror" ||
            a === "--prune"
          ) {
            findings.push({
              code: "HOOK_GIT_FORCE_OR_DELETE_PUSH",
              severity: "block",
              command: rawLine,
              reason: `Destructive 'git push' flag '${a}' blocked (prevents force-pushing protected branches or deleting/overwriting immutable release tags).`,
              remediation: "Push fast-forward commits and brand-new tags cleanly, or route through `reflatch proxy`.",
            });
            return;
          }
          if (a === "-o" || a === "--push-option" || a.startsWith("--push-option=") || /^-o.+/.test(a)) {
            findings.push({
              code: "HOOK_GIT_PUSH_OPTION_SMUGGLING",
              severity: "block",
              command: rawLine,
              reason: `Git push-option '${a}' denied by default (prevents -o ci.skip / ci.variable / secret-skip smuggling!).`,
              remediation: "Remove push options before pushing.",
            });
            return;
          }
          // Combined short flags like `-fu`, `-df`, `-uo`!
          if (/^-[A-Za-z]{2,}$/.test(a)) {
            if (a.includes("f") || a.includes("d")) {
              findings.push({
                code: "HOOK_GIT_FORCE_OR_DELETE_PUSH",
                severity: "block",
                command: rawLine,
                reason: `Destructive clustered 'git push' flag '${a}' blocked.`,
                remediation: "Avoid -f/-d force/delete flags on git push.",
              });
              return;
            }
            if (a.includes("o")) {
              findings.push({
                code: "HOOK_GIT_PUSH_OPTION_SMUGGLING",
                severity: "block",
                command: rawLine,
                reason: `Clustered 'git push' option flag '${a}' (-o) denied by default.`,
                remediation: "Remove push options before pushing.",
              });
              return;
            }
          }
        }
        if ((pastDashDash || !a.startsWith("-")) && (a.startsWith("+") || a.startsWith(":"))) {
          findings.push({
            code: "HOOK_GIT_FORCE_OR_DELETE_PUSH",
            severity: "block",
            command: rawLine,
            reason: `Destructive Git refspec '${a}' blocked (force '+' or remote deletion ':' prohibited).`,
            remediation: "Use non-forced fast-forward refspecs without '+' or leading ':'.",
          });
          return;
        }
      }
    }

    if (sub === "tag") {
      for (const a of subArgs) {
        if (a === "--") break;
        if (
          a === "-f" ||
          a === "--force" ||
          a === "-d" ||
          a === "--delete" ||
          (/^-[A-Za-z]{2,}$/.test(a) && (a.includes("f") || a.includes("d")))
        ) {
          findings.push({
            code: "HOOK_GIT_TAG_MUTATION",
            severity: "block",
            command: rawLine,
            reason: `Mutable tag operation 'git tag ${a}' blocked (release tags are append-only immutable).`,
            remediation: "Create a new semver tag instead of moving or deleting an existing tag.",
          });
          return;
        }
      }
    }
  }
}

function auditReleaseShellCommandInner(command: string, depth: number): { segments: number; findings: ShellHookFinding[] } {
  const findings: ShellHookFinding[] = [];
  if (depth > 5) {
    findings.push({
      code: "HOOK_UNCLOSED_SYNTAX",
      severity: "block",
      command,
      reason: "Excessive shell nesting depth (>5) rejected (fail-closed).",
      remediation: "Simplify shell command without deeply nested subshells.",
    });
    return { segments: 0, findings };
  }

  const tok = tokenizePosixShell(command);
  if (!tok.ok) {
    findings.push({
      code: "HOOK_UNCLOSED_SYNTAX",
      severity: "block",
      command,
      reason: tok.reason,
      remediation: "Provide a syntactically balanced shell command.",
    });
    return { segments: 0, findings };
  }

  let totalSegments = tok.segments.length;
  for (const sub of tok.nestedSubstitutions) {
    const inner = auditReleaseShellCommandInner(sub, depth + 1);
    totalSegments += inner.segments;
    findings.push(...inner.findings);
  }

  for (const seg of tok.segments) {
    const unwrapped = unwrapSegment(seg, findings, depth);
    if (!unwrapped) continue;
    inspectCommand(unwrapped.cmd, unwrapped.args, unwrapped.envVars, seg.tokens.join(" "), findings);
  }

  return { segments: totalSegments, findings };
}

export function auditReleaseShellCommand(command: string): ShellHookReport {
  const { segments, findings } = auditReleaseShellCommandInner(command, 0);
  const blockCount = findings.filter((f) => f.severity === "block").length;
  const warnCount = findings.filter((f) => f.severity === "warn").length;
  const verdict: ReleaseVerdict = blockCount > 0 ? "BLOCK" : warnCount > 0 ? "HOLD_APPROVAL" : "ALLOW";
  return {
    schemaVersion: "reflatch.hook.v1",
    verdict,
    blockCount,
    warnCount,
    segmentsAnalyzed: segments,
    findings,
  };
}
