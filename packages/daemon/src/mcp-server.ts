/**
 * RefLatch v1.1.0 — Zero-Dependency JSON-RPC 2.0 MCP Stdio Server (`reflatch mcp`).
 *
 * Security invariants (2nd Staff Red-Team Hardened):
 *   - Strict 4 MiB per-line Buffer cap with `discardingUntilNewline` drain (prevents oversized-line tail desync).
 *   - Fatal UTF-8 decoding (`new TextDecoder("utf-8", { fatal: true })`) on stdin lines and manifests.
 *   - Serialized async message queue (eliminates concurrent chunk races and preserves JSON-RPC order).
 *   - Truly read-only `reflatch_list_ambiguous_slots`: NEVER calls `mkdirSync`/`chmodSync`/creates SQLite files!
 *   - Strict JSON-RPC 2.0 `id` validation (`string | number | null`) and `-32602` on invalid argument types.
 *   - Uses `O_NOFOLLOW | O_NONBLOCK` 32 MiB safe file reads and validates `release.lock` `schemaVersion`.
 */

import { closeSync, constants as fsConstants, existsSync, fstatSync, openSync, readSync } from "node:fs";
import { basename } from "node:path";
import {
  auditGitReceivePack,
  auditNpmTarball,
  auditPyPiSdist,
  auditPyPiWheel,
  auditReleaseShellCommand,
  getReproScenarioById,
  parseStrictJson,
  REPRO_SCENARIOS,
  type ArtifactAuditReport,
  type ReleaseLockFile,
} from "@reflatch/core";
import { RefLatchStore, resolveDefaultStateDbPath } from "./store.ts";

const MAX_STDIO_LINE_BYTES = 4 * 1024 * 1024;
const MAX_FILE_BYTES = 32 * 1024 * 1024;
const SERVER_VERSION = "1.1.0";
const decStrict = new TextDecoder("utf-8", { fatal: true });

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function isValidRpcId(id: unknown): id is string | number | null {
  return id === null || typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
}

function readSafeBytes(filePath: string, maxBytes = MAX_FILE_BYTES): Uint8Array {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
  const fd = openSync(filePath, flags);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error(`Not a regular file: '${filePath}'`);
    if (st.size > maxBytes) throw new Error(`File exceeds ${maxBytes} byte cap`);
    const buf = Buffer.allocUnsafe(st.size);
    let off = 0;
    while (off < st.size) {
      const n = readSync(fd, buf, off, st.size - off, off);
      if (n === 0) break;
      off += n;
    }
    return new Uint8Array(buf.buffer, buf.byteOffset, off);
  } finally {
    closeSync(fd);
  }
}

function requireOptionalNonEmptyString(obj: Record<string, unknown>, key: string): string | undefined {
  if (obj[key] === undefined) return undefined;
  if (typeof obj[key] !== "string" || !obj[key].trim()) {
    throw Object.assign(new Error(`Argument '${key}' must be a non-empty string when provided`), { rpcCode: -32602 });
  }
  return obj[key];
}

export const REFLATCH_MCP_TOOLS = [
  {
    name: "reflatch_check_shell_command",
    description:
      "Inspect a shell command (npm publish, twine upload, git push, git tag) with RefLatch's POSIX shell tokenizer before execution.",
    inputSchema: {
      type: "object",
      properties: { command: { type: "string", description: "Shell command line to inspect" } },
      required: ["command"],
    },
  },
  {
    name: "reflatch_audit_artifact_file",
    description:
      "Audit a packed local .tgz, .whl, or .tar.gz release artifact for .map leaks, .pth hijacks, parser differentials, and optional HEAD parity.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Path to .tgz, .whl, or .tar.gz file" },
        headPkgPath: { type: "string", description: "Optional path to committed HEAD package.json" },
        headPyprojectPath: { type: "string", description: "Optional path to committed HEAD pyproject.toml" },
        lockPath: { type: "string", description: "Optional path to .reflatch/release.lock" },
      },
      required: ["path"],
    },
  },
  {
    name: "reflatch_audit_repro_scenario",
    description:
      "Run one of RefLatch's 6 built-in March 2026 sanitized structural repro fixtures or clean controls.",
    inputSchema: {
      type: "object",
      properties: {
        scenarioId: {
          type: "string",
          description: `Scenario ID (${REPRO_SCENARIOS.map((s) => s.id).join(", ")})`,
        },
      },
      required: ["scenarioId"],
    },
  },
  {
    name: "reflatch_list_ambiguous_slots",
    description:
      "Read-only check for AMBIGUOUS_TIMEOUT or PENDING_FORWARD release slots in an existing RefLatch SQLite state store.",
    inputSchema: {
      type: "object",
      properties: {
        dbPath: { type: "string", description: "Optional path to existing RefLatch SQLite state.db" },
      },
    },
  },
] as const;

export async function handleRefLatchMcpMessage(raw: unknown): Promise<Record<string, unknown> | null> {
  if (!isPlainObject(raw) || raw.jsonrpc !== "2.0" || typeof raw.method !== "string") {
    return {
      jsonrpc: "2.0",
      id: isPlainObject(raw) && isValidRpcId(raw.id) ? raw.id : null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
    };
  }

  // Notifications have no `id` member (per JSON-RPC 2.0 spec, return null / no response)
  if (raw.id === undefined) {
    return null;
  }
  if (!isValidRpcId(raw.id)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "JSON-RPC 2.0 id must be string, finite number, or null" },
    };
  }

  const id = raw.id;
  const method = raw.method;
  const params = raw.params;

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "reflatch-mcp", version: SERVER_VERSION },
      },
    };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: REFLATCH_MCP_TOOLS },
    };
  }

  if (method === "tools/call") {
    if (!isPlainObject(params) || typeof params.name !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "tools/call requires plain-object params with string name" },
      };
    }
    const args = params.arguments === undefined ? {} : params.arguments;
    if (!isPlainObject(args)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "tools/call arguments must be a plain JSON object" },
      };
    }

    try {
      let payload: unknown;
      if (params.name === "reflatch_check_shell_command") {
        if (typeof args.command !== "string") {
          throw Object.assign(new Error("command must be a string"), { rpcCode: -32602 });
        }
        payload = auditReleaseShellCommand(args.command);
      } else if (params.name === "reflatch_audit_artifact_file") {
        if (typeof args.path !== "string" || !args.path.trim()) {
          throw Object.assign(new Error("path must be a non-empty string"), { rpcCode: -32602 });
        }
        const headPkgPath = requireOptionalNonEmptyString(args, "headPkgPath");
        const headPyPath = requireOptionalNonEmptyString(args, "headPyprojectPath");
        const lockPath = requireOptionalNonEmptyString(args, "lockPath");

        const bytes = readSafeBytes(args.path);
        const filename = basename(args.path);
        const lower = filename.toLowerCase();
        const headPkg = headPkgPath ? decStrict.decode(readSafeBytes(headPkgPath, 2 * 1024 * 1024)) : undefined;
        const headPy = headPyPath ? decStrict.decode(readSafeBytes(headPyPath, 2 * 1024 * 1024)) : undefined;
        let lockFile: ReleaseLockFile | null = null;
        if (lockPath) {
          const parsedLock = parseStrictJson(decStrict.decode(readSafeBytes(lockPath, 1024 * 1024))) as ReleaseLockFile;
          if (!parsedLock || parsedLock.schemaVersion !== "reflatch.release.v1") {
            throw new Error(`Invalid .reflatch/release.lock schemaVersion in '${lockPath}'`);
          }
          lockFile = parsedLock;
        }
        if (lower.endsWith(".whl")) {
          payload = await auditPyPiWheel(bytes, { filename, headPyprojectTomlText: headPy, lockFile });
        } else if (lower.endsWith(".tar.gz")) {
          payload = await auditPyPiSdist(bytes, { filename, headPyprojectTomlText: headPy, lockFile });
        } else if (lower.endsWith(".tgz")) {
          payload = await auditNpmTarball(bytes, { filename, headPackageJsonText: headPkg, lockFile });
        } else {
          throw new Error(`Unsupported artifact extension '${filename}' (expected .tgz, .whl, or .tar.gz)`);
        }
      } else if (params.name === "reflatch_audit_repro_scenario") {
        if (typeof args.scenarioId !== "string" || !args.scenarioId.trim()) {
          throw Object.assign(new Error("scenarioId must be a non-empty string"), { rpcCode: -32602 });
        }
        const sc = getReproScenarioById(args.scenarioId);
        if (!sc) throw new Error(`Unknown scenarioId '${args.scenarioId}'`);
        const bytes = await sc.buildBytes();
        let report: ArtifactAuditReport;
        if (sc.ecosystem === "npm") {
          report = await auditNpmTarball(bytes, { filename: sc.filename, headPackageJsonText: sc.headPackageJsonText, lockFile: sc.lockFile ?? null });
        } else if (sc.ecosystem === "pypi-wheel") {
          report = await auditPyPiWheel(bytes, { filename: sc.filename, headPyprojectTomlText: sc.headPyprojectTomlText, lockFile: sc.lockFile ?? null });
        } else if (sc.ecosystem === "pypi-sdist") {
          report = await auditPyPiSdist(bytes, { filename: sc.filename, headPyprojectTomlText: sc.headPyprojectTomlText, lockFile: sc.lockFile ?? null });
        } else {
          report = await auditGitReceivePack(bytes, { filename: sc.filename, lockFile: sc.lockFile ?? null });
        }
        payload = report;
      } else if (params.name === "reflatch_list_ambiguous_slots") {
        const customDb = requireOptionalNonEmptyString(args, "dbPath");
        const dbPath = customDb ?? resolveDefaultStateDbPath(process.cwd());
        // Strictly read-only: NEVER create files or chmod directories!
        if (!existsSync(dbPath)) {
          payload = { dbPath, exists: false, ambiguousSlots: [] };
        } else {
          const store = new RefLatchStore(dbPath, { readonly: true });
          try {
            payload = { dbPath: store.dbPath, exists: true, ambiguousSlots: store.listAmbiguousSlots() };
          } finally {
            store.close();
          }
        }
      } else {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown MCP tool '${params.name}'` },
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
        },
      };
    } catch (err) {
      const rpcCode = (err as { rpcCode?: number })?.rpcCode;
      if (rpcCode === -32602) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: err instanceof Error ? err.message : String(err) },
        };
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: '${method}'` },
  };
}

export function startRefLatchMcpStdioServer(): void {
  let lineChunks: Buffer[] = [];
  let lineBytes = 0;
  let discardingUntilNewline = false;
  let queue: Promise<void> = Promise.resolve();

  const writeSafe = (obj: Record<string, unknown>) => {
    try {
      process.stdout.write(JSON.stringify(obj) + "\n");
    } catch {
      // Ignore broken pipe
    }
  };

  const enqueueLine = (rawLine: Buffer) => {
    queue = queue
      .then(async () => {
        let text: string;
        try {
          text = decStrict.decode(rawLine).trim();
        } catch {
          writeSafe({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid UTF-8 in JSON-RPC line" } });
          return;
        }
        if (!text) return;
        try {
          const parsed = parseStrictJson(text);
          const resp = await handleRefLatchMcpMessage(parsed);
          if (resp) writeSafe(resp);
        } catch (err) {
          writeSafe({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: `Parse error: ${err instanceof Error ? err.message : String(err)}` },
          });
        }
      })
      .catch(() => {});
  };

  process.stdin.on("data", (chunk: Buffer | string) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
    let start = 0;
    while (start < buf.length) {
      const nl = buf.indexOf(0x0a, start);
      const end = nl === -1 ? buf.length : nl;
      const seg = buf.subarray(start, end);

      if (discardingUntilNewline) {
        if (nl !== -1) discardingUntilNewline = false;
      } else {
        if (lineBytes + seg.length > MAX_STDIO_LINE_BYTES) {
          lineChunks = [];
          lineBytes = 0;
          discardingUntilNewline = nl === -1;
          writeSafe({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "MCP stdio line exceeded 4 MiB limit (fail-closed)" },
          });
        } else {
          if (seg.length > 0) {
            lineChunks.push(seg);
            lineBytes += seg.length;
          }
          if (nl !== -1) {
            const full = lineChunks.length === 1 ? lineChunks[0]! : Buffer.concat(lineChunks, lineBytes);
            lineChunks = [];
            lineBytes = 0;
            enqueueLine(full);
          }
        }
      }
      start = nl === -1 ? buf.length : nl + 1;
    }
  });

  process.stdin.on("end", () => {
    if (!discardingUntilNewline && lineBytes > 0) {
      const full = lineChunks.length === 1 ? lineChunks[0]! : Buffer.concat(lineChunks, lineBytes);
      lineChunks = [];
      lineBytes = 0;
      enqueueLine(full);
    }
  });

  process.stdin.on("error", () => {});
  process.stdout.on("error", () => {});
}
