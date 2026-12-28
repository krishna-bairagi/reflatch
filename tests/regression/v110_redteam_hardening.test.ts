/**
 * RefLatch v1.1.0 — 2nd Independent Staff Security Red-Team Audit Regression Suite.
 * Locks down all 14 P0 & P1 findings across shell-hook, OTLP, MCP server, and CLI.
 */

import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  auditNpmTarball,
  auditReleaseShellCommand,
  buildRefLatchOtlpTrace,
  buildSyntheticTgz,
} from "../../packages/core/src/index.ts";
import { handleRefLatchMcpMessage } from "../../packages/daemon/src/index.ts";

describe("2nd Staff Red-Team Audit Regressions (RefLatch v1.1.0 — 14 P0+P1 PoCs)", () => {
  test("P0 shell-hook bypasses: last-wins --registry, twine -u / cross-tool env, env -i/-u/sudo, poetry -n, --no-dry-run, value flags, clustered git flags, ANSI-C & line continuation, wrappers", () => {
    const exploits = [
      // Last-wins & post-`--` registry smuggling
      "npm publish --registry http://127.0.0.1:8791 --registry https://registry.npmjs.org",
      "npm publish -- --registry=http://127.0.0.1:8791",
      // `-u` is --username in twine, NOT URL! Plus cross-tool env confusion
      "twine upload -u http://127.0.0.1:8791 dist/*",
      "TWINE_REPOSITORY_URL=http://127.0.0.1:8791 uv publish",
      "UV_PUBLISH_URL=http://127.0.0.1:8791 twine upload dist/*",
      "npm_config_registry=http://127.0.0.1:8791 yarn npm publish",
      "yarn npm publish --registry http://127.0.0.1:8791",
      // env -i / env -u / sudo env clearing
      "npm_config_registry=http://127.0.0.1:8791 env -u npm_config_registry npm publish",
      "npm_config_registry=http://127.0.0.1:8791 env -i npm publish",
      "npm_config_registry=http://127.0.0.1:8791 sudo npm publish",
      // `-n` on poetry/hatch/uv/npm is NOT dry-run; `--dry-run --no-dry-run` / `--dry-run=false`
      "poetry publish -n",
      "hatch publish -n",
      "npm publish -n",
      "npm publish --dry-run --no-dry-run",
      "npm publish --dry-run --dry-run=false",
      "git push --force --dry-run --no-dry-run origin main",
      "git push --force origin main -- --dry-run",
      // Value-taking global flags before subcommand
      "npm --workspace pkg-a publish",
      "npm --workspace pkg unpublish pkg --force",
      "pnpm --filter pkg-a publish",
      "yarn --cwd pkg-a npm publish",
      "bun --cwd pkg-a publish",
      "twine --no-color upload dist/*",
      "uv --directory pkg publish",
      "poetry --directory pkg publish",
      // Combined short flags, --namespace, -c push.pushOption
      "git push -fu origin main",
      "git push -df origin v1.0.0",
      "git push -uo ci.skip origin main",
      "git tag -df v1.0.0",
      "git tag -fa v1.0.0 -m x",
      "git --namespace foo push --force origin main",
      "git -c push.pushOption=ci.skip push origin main",
      // POSIX parser differentials: ANSI-C $'...', backslash-LF, nested backticks, braces/keywords/redirs
      "echo $'\\''; npm publish; # '",
      "npm pub\\\nlish",
      "echo `echo \\`npm publish\\``",
      "{ npm publish; }",
      "! npm publish",
      "if true; then npm publish; fi",
      ">/dev/null npm publish",
      // Wrapper & shell-c fail-open bypasses
      "A1=1 A2=2 A3=3 A4=4 A5=5 A6=6 A7=7 A8=8 A9=9 A10=10 A11=11 A12=12 A13=13 A14=14 A15=15 A16=16 A17=17 npm publish",
      "bash -C -c 'npm publish'",
      "bash -c -- 'npm publish'",
      "bash <<< 'npm publish'",
      "echo 'npm publish' | bash",
      "env -C /tmp npm publish",
      "env -S 'npm publish'",
      "timeout -s KILL 30 npm publish",
      "npx -c 'npm publish'",
      "python3.12 -u -m twine upload dist/*",
    ];

    for (const cmd of exploits) {
      const rep = auditReleaseShellCommand(cmd);
      expect(rep.verdict).toBe("BLOCK");
    }
  });

  test("P0/P1 CLI `check-cmd` unquoted flags & `hook-claude` non-string command fail closed", () => {
    const cli = join(process.cwd(), "packages", "cli", "src", "index.ts");

    // Unquoted `reflatch check-cmd git push --force origin main` MUST exit 1 (BLOCK)!
    const r1 = spawnSync("bun", [cli, "check-cmd", "git", "push", "--force", "origin", "main"], { encoding: "utf8" });
    expect(r1.status).toBe(1);
    expect(r1.stdout).toContain("[BLOCK]");

    // `reflatch check-cmd --json "npm publish --access public"` MUST parse --json properly!
    const r2 = spawnSync("bun", [cli, "check-cmd", "--json", "npm publish --access public"], { encoding: "utf8" });
    expect(r2.status).toBe(1);
    expect(JSON.parse(r2.stdout).verdict).toBe("BLOCK");

    // `hook-claude` with array `command` or missing command MUST deny (fail-closed)!
    const r3 = spawnSync("bun", [cli, "hook-claude"], {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: ["npm", "publish"] } }),
      encoding: "utf8",
    });
    expect(r3.status).toBe(0);
    expect(JSON.parse(r3.stdout).hookSpecificOutput.permissionDecision).toBe("deny");
  });

  test("P0/P1 MCP `reflatch_list_ambiguous_slots` is strictly read-only (NEVER creates files/dirs) & returns -32602 on bad types", async () => {
    const dir = mkdtempSync(join(tmpdir(), "reflatch-ro-"));
    try {
      const missingDb = join(dir, "nonexistent-sub", "state.db");
      const res = await handleRefLatchMcpMessage({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "reflatch_list_ambiguous_slots", arguments: { dbPath: missingDb } },
      });
      const text = ((res?.result as { content: Array<{ text: string }> }).content[0]!).text;
      const body = JSON.parse(text);
      expect(body.exists).toBe(false);
      expect(body.ambiguousSlots).toEqual([]);
      // Must NOT have created the parent dir or SQLite DB!
      expect(existsSync(missingDb)).toBe(false);
      expect(existsSync(join(dir, "nonexistent-sub"))).toBe(false);

      // Non-string optional lockPath returns JSON-RPC -32602
      const badType = await handleRefLatchMcpMessage({
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "reflatch_audit_artifact_file", arguments: { path: "a.tgz", lockPath: null } },
      });
      expect((badType?.error as { code: number }).code).toBe(-32602);

      // Notification without id returns null
      expect(await handleRefLatchMcpMessage({ jsonrpc: "2.0", method: "custom/notify" })).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("P1 OTLP prevents uint64 nanosecond overflow and generates distinct traceIds for different timestamps/verdicts", async () => {
    const tgz = await buildSyntheticTgz({ "package/package.json": '{"name":"o","version":"1.0.0"}' });
    const rep = await auditNpmTarball(tgz, { filename: "o-1.0.0.tgz" });

    const huge = await buildRefLatchOtlpTrace([rep], { timestampMs: Number.MAX_SAFE_INTEGER });
    const rootHuge = huge.resourceSpans[0]!.scopeSpans[0]!.spans[0]!;
    expect(BigInt(rootHuge.endTimeUnixNano)).toBeLessThanOrEqual(18_446_744_073_709_551_615n);
    expect(BigInt(rootHuge.endTimeUnixNano)).toBeGreaterThan(BigInt(rootHuge.startTimeUnixNano));

    const t1 = await buildRefLatchOtlpTrace([rep], { timestampMs: 1_700_000_000_000 });
    const t2 = await buildRefLatchOtlpTrace([rep], { timestampMs: 1_700_000_001_000 });
    expect(t1.resourceSpans[0]!.scopeSpans[0]!.spans[0]!.traceId).not.toBe(
      t2.resourceSpans[0]!.scopeSpans[0]!.spans[0]!.traceId
    );
  });
});
