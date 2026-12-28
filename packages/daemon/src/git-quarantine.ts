/**
 * RefLatch v1.0.0 — Isolated Git Packfile Quarantine & Ancestry Verifier.
 *
 * Solves Judge #2's `new_oid` Ancestry Paradox:
 *   During `git push`, `new_oid` does NOT exist on the upstream remote yet — it is inside the
 *   in-flight packfile! Reading the agent's own `.git` directory would let a compromised agent forge
 *   commit graph state. Instead, RefLatch unpacks the in-flight packfile into an ephemeral `0700`
 *   quarantine directory using `git index-pack --strict --fix-thin` against a trusted local bare
 *   mirror (`GIT_ALTERNATE_OBJECT_DIRECTORIES`), then runs `git merge-base --is-ancestor` inside
 *   that isolated environment and destroys the quarantine directory immediately afterward.
 */

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { GitRefTransitionSpec } from "@reflatch/core";
import { isZeroOid } from "@reflatch/core";

export interface GitQuarantineOptions {
  /** Path to a trusted bare mirror repository (e.g., maintained by the daemon, NEVER the agent's `.git`!). */
  mirrorRepoDir: string;
  /** Optional explicit git binary path (defaults to `/usr/bin/git` or `git` in sanitized PATH). */
  gitBin?: string;
  /** Timeout in ms per git subprocess (default 15,000ms). */
  timeoutMs?: number;
}

export interface GitQuarantineResult {
  ok: boolean;
  /** Map of `"oldOid..newOid"` -> `true` (fast-forward ancestor) or `false` (non-fast-forward). */
  ancestryChecks: Record<string, boolean>;
  reason?: string;
}

const SAFE_PATH = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin";
const HEX_OID_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const SAFE_GIT_ARGS = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"];

function buildSanitizedGitEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  return {
    PATH: SAFE_PATH,
    HOME: tmpdir(),
    LANG: "C",
    LC_ALL: "C",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
    ...extra,
  };
}

/**
 * Unpacks an in-flight `git-receive-pack` packfile into an ephemeral `0700` quarantine directory
 * and checks fast-forward ancestry (`merge-base --is-ancestor oldOid newOid`) for every non-zero update.
 */
export function verifyGitQuarantineAncestry(
  packBytes: Uint8Array,
  commands: GitRefTransitionSpec[],
  opts: GitQuarantineOptions
): GitQuarantineResult {
  const mirrorDir = resolve(opts.mirrorRepoDir);
  const mirrorObjectsDir = join(mirrorDir, "objects");
  if (!existsSync(mirrorObjectsDir)) {
    return {
      ok: false,
      ancestryChecks: {},
      reason: `Trusted Git mirror objects directory missing at '${mirrorObjectsDir}'`,
    };
  }

  const gitBin = opts.gitBin ?? "git";
  const timeout = opts.timeoutMs ?? 15_000;

  // Only transitions with both oldOid != 0 and newOid != 0 require ancestry verification
  const updateCmds = commands.filter((c) => !isZeroOid(c.oldOid) && !isZeroOid(c.newOid));
  if (updateCmds.length === 0 && packBytes.byteLength === 0) {
    return { ok: true, ancestryChecks: {} };
  }

  const quarantineBase = mkdtempSync(join(tmpdir(), "reflatch-gitq-"));
  const quarantinePackDir = join(quarantineBase, "pack");
  mkdirSync(quarantinePackDir, { recursive: true, mode: 0o700 });

  try {
    const env = buildSanitizedGitEnv({
      GIT_DIR: mirrorDir,
      GIT_OBJECT_DIRECTORY: quarantineBase,
      GIT_ALTERNATE_OBJECT_DIRECTORIES: mirrorObjectsDir,
    });

    if (packBytes.byteLength > 0) {
      const packOutPath = join(quarantinePackDir, "incoming.pack");
      // `--strict` validates object integrity (fsck), `--fix-thin` completes thin packs against mirror objects!
      const idxProc = spawnSync(
        gitBin,
        [...SAFE_GIT_ARGS, "index-pack", "--strict", "--fix-thin", "--stdin", packOutPath],
        {
          input: Buffer.from(packBytes.buffer, packBytes.byteOffset, packBytes.byteLength),
          env,
          timeout,
          maxBuffer: 4 * 1024 * 1024,
        }
      );

      if (idxProc.error || idxProc.status !== 0) {
        const stderr = idxProc.stderr ? idxProc.stderr.toString("utf8").trim() : String(idxProc.error ?? "");
        return {
          ok: false,
          ancestryChecks: {},
          reason: `Quarantined git index-pack --strict --fix-thin failed (exit=${idxProc.status}): ${stderr}`,
        };
      }
    }

    const ancestryChecks: Record<string, boolean> = {};
    for (const cmd of updateCmds) {
      if (!HEX_OID_RE.test(cmd.oldOid) || !HEX_OID_RE.test(cmd.newOid)) {
        return {
          ok: false,
          ancestryChecks,
          reason: `Invalid non-hex OID in git quarantine ancestry check for '${cmd.refName}'`,
        };
      }
      const key = `${cmd.oldOid}..${cmd.newOid}`;
      if (cmd.oldOid === cmd.newOid) {
        ancestryChecks[key] = true;
        continue;
      }

      // First verify target OID resolves cleanly and is a commit object for branch refs!
      const catNew = spawnSync(gitBin, [...SAFE_GIT_ARGS, "cat-file", "-t", "--", cmd.newOid], { env, timeout });
      if (catNew.status !== 0) {
        return {
          ok: false,
          ancestryChecks,
          reason: `Target OID '${cmd.newOid}' for '${cmd.refName}' could not be resolved in quarantined packfile`,
        };
      }
      const objType = (catNew.stdout ? catNew.stdout.toString("utf8") : "").trim();
      if (cmd.refName.startsWith("refs/heads/") && objType !== "commit") {
        return {
          ok: false,
          ancestryChecks,
          reason: `Branch ref '${cmd.refName}' target OID '${cmd.newOid}' is '${objType}', not a commit`,
        };
      }

      const mb = spawnSync(gitBin, [...SAFE_GIT_ARGS, "merge-base", "--is-ancestor", cmd.oldOid, cmd.newOid], {
        env,
        timeout,
      });
      if (mb.status === 0) {
        ancestryChecks[key] = true;
      } else if (mb.status === 1) {
        ancestryChecks[key] = false;
      } else {
        const stderr = mb.stderr ? mb.stderr.toString("utf8").trim() : String(mb.error ?? "");
        return {
          ok: false,
          ancestryChecks,
          reason: `git merge-base failed for '${cmd.refName}' (${key}): ${stderr}`,
        };
      }
    }

    return { ok: true, ancestryChecks };
  } finally {
    try {
      rmSync(quarantineBase, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
  }
}
