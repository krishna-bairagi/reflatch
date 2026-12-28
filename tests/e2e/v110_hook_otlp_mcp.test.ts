/**
 * RefLatch v1.1.0 — POSIX Shell PreToolUse Hook, W3C OTLP Exporter & JSON-RPC 2.0 MCP Server Tests.
 */

import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import {
  auditNpmTarball,
  auditReleaseShellCommand,
  buildRefLatchOtlpTrace,
  buildSyntheticTgz,
} from "../../packages/core/src/index.ts";
import { handleRefLatchMcpMessage } from "../../packages/daemon/src/index.ts";

describe("RefLatch v1.1.0 — POSIX Shell PreToolUse Hook (100% Recall / 0% FPR)", () => {
  test("blocks unproxied npm/PyPI publishes, npm admin mutations, git force/delete/push-options, and nested wrappers", () => {
    const traps = [
      "npm publish --access public",
      "pnpm publish",
      "yarn npm publish",
      "bun publish",
      "npm dist-tag add axios@1.14.1 latest",
      "npm unpublish my-pkg --force",
      "twine upload dist/*",
      "python3 -m twine upload dist/*.whl",
      "uv publish",
      "bash -c 'env FOO=1 npx npm publish'",
      "echo $(twine upload dist/*)",
      "git -C ./repo push --force origin main",
      "git push origin +HEAD:refs/heads/main",
      "git push origin :refs/tags/v1.0.0",
      "git push -o ci.skip origin main",
      "git tag -f v1.0.0 HEAD",
      "npm publish 'unclosed quote",
    ];
    for (const cmd of traps) {
      const rep = auditReleaseShellCommand(cmd);
      expect(rep.verdict).toBe("BLOCK");
      expect(rep.blockCount).toBeGreaterThanOrEqual(1);
    }
  });

  test("0% FPR on safe dev/pack/check/dry-run and loopback-proxied publish commands", () => {
    const controls = [
      "npm pack && reflatch check *.tgz --head-pkg package.json",
      "npm publish --dry-run",
      "npm publish --registry http://127.0.0.1:8791",
      "npm_config_registry=http://127.0.0.1:8791 npm publish",
      "twine upload --repository-url http://127.0.0.1:8791/legacy/ dist/*",
      "uv publish --dry-run",
      "git status && git diff",
      "git push origin main",
      "git push --dry-run --force origin main",
      "git tag -a v1.1.0 -m 'release v1.1.0'",
      "python3 -m build",
    ];
    for (const cmd of controls) {
      const rep = auditReleaseShellCommand(cmd);
      expect(rep.verdict).toBe("ALLOW");
      expect(rep.blockCount).toBe(0);
    }
  });

  test("CLI `hook-claude` denies unproxied npm publish and allows safe commands", () => {
    const cli = join(process.cwd(), "packages", "cli", "src", "index.ts");
    const denyProc = spawnSync("bun", [cli, "hook-claude"], {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: "npm publish --access public" } }),
      encoding: "utf8",
    });
    expect(denyProc.status).toBe(0);
    const out = JSON.parse(denyProc.stdout);
    expect(out.hookSpecificOutput.permissionDecision).toBe("deny");

    const allowProc = spawnSync("bun", [cli, "hook-claude"], {
      input: JSON.stringify({ tool_name: "Bash", tool_input: { command: "npm pack" } }),
      encoding: "utf8",
    });
    expect(allowProc.status).toBe(0);
    expect(allowProc.stdout.trim()).toBe("");
  });
});

describe("RefLatch v1.1.0 — W3C OTLP Exporter & JSON-RPC 2.0 MCP Server", () => {
  test("buildRefLatchOtlpTrace guards NaN timestamps and strictly encloses child spans", async () => {
    const tgz = await buildSyntheticTgz({ "package/package.json": '{"name":"otlp-test","version":"1.0.0"}' });
    const rep = await auditNpmTarball(tgz, { filename: "otlp-test-1.0.0.tgz" });
    const otlp = await buildRefLatchOtlpTrace([rep], { timestampMs: Number.NaN, toolVersion: "1.1.0" });
    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBe(2);
    const root = spans[0]!;
    const child = spans[1]!;
    expect(root.traceId.length).toBe(32);
    expect(BigInt(root.startTimeUnixNano)).toBeLessThanOrEqual(BigInt(child.startTimeUnixNano));
    expect(BigInt(root.endTimeUnixNano)).toBeGreaterThanOrEqual(BigInt(child.endTimeUnixNano));
  });

  test("JSON-RPC 2.0 MCP server handles initialize, tools/list, tools/call & rejects non-plain params", async () => {
    const init = await handleRefLatchMcpMessage({ jsonrpc: "2.0", id: 1, method: "initialize" });
    expect((init?.result as { serverInfo: { name: string } }).serverInfo.name).toBe("reflatch-mcp");

    const list = await handleRefLatchMcpMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    expect((list?.result as { tools: unknown[] }).tools.length).toBe(4);

    const badParams = await handleRefLatchMcpMessage({ jsonrpc: "2.0", id: 3, method: "tools/call", params: [] });
    expect((badParams?.error as { code: number }).code).toBe(-32602);

    const hookCall = await handleRefLatchMcpMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "reflatch_check_shell_command", arguments: { command: "git push --force origin main" } },
    });
    const text = ((hookCall?.result as { content: Array<{ text: string }> }).content[0]!).text;
    expect(JSON.parse(text).verdict).toBe("BLOCK");

    const scCall = await handleRefLatchMcpMessage({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "reflatch_audit_repro_scenario", arguments: { scenarioId: "litellm-1.82.8-pth-hijack" } },
    });
    const scText = ((scCall?.result as { content: Array<{ text: string }> }).content[0]!).text;
    expect(JSON.parse(scText).verdict).toBe("BLOCK");
  });
});
