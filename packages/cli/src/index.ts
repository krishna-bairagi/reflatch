#!/usr/bin/env bun
/**
 * RefLatch v1.0.0 — npm / PyPI / Git Outbound Release & Artifact Airlock CLI.
 */

import { randomBytes, randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  mkdirSync,
  openSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import {
  auditGitReceivePack,
  auditNpmTarball,
  auditPyPiSdist,
  auditPyPiWheel,
  auditReleaseShellCommand,
  auditReportsToSarif,
  buildRefLatchOtlpTrace,
  derivePublicKeyHexFromPrivate,
  generateEd25519KeyPair,
  parseStrictJson,
  REPRO_SCENARIOS,
  signReleaseManifestToken,
  type ArtifactAuditReport,
  type ReleaseLockFile,
  type ReleaseManifestArtifactSlot,
  type SignedReleaseManifestToken,
} from "@reflatch/core";
import { RefLatchStore, resolveDefaultStateDbPath, startRefLatchMcpStdioServer, startRefLatchProxy } from "@reflatch/daemon";

const VERSION = "1.1.0";
const MAX_FILE_BYTES = 32 * 1024 * 1024;

/** Reads a regular file safely with O_NOFOLLOW | O_NONBLOCK and a strict byte limit. */
function readFileSafeBytes(filePath: string, maxBytes = MAX_FILE_BYTES): Uint8Array {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
  const fd = openSync(filePath, flags);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error(`Refusing non-regular file '${filePath}'`);
    if (st.size > maxBytes) throw new Error(`File '${filePath}' exceeds ${maxBytes} byte limit (${st.size} bytes)`);
    const buf = Buffer.allocUnsafe(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return new Uint8Array(buf.buffer, buf.byteOffset, offset);
  } finally {
    closeSync(fd);
  }
}

function readFileSafeText(filePath: string, maxBytes = 4 * 1024 * 1024): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(readFileSafeBytes(filePath, maxBytes));
}

function readKeyFileStrict0600(filePath: string): string {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
  const fd = openSync(filePath, flags);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error(`Refusing non-regular key file '${filePath}'`);
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) {
      throw new Error(`Key file '${filePath}' permissions are too open (mode 0o${(st.mode & 0o777).toString(8)}); require 0600`);
    }
    if (st.size > 65536) throw new Error(`Key file '${filePath}' exceeds 64 KiB`);
    const buf = Buffer.allocUnsafe(st.size);
    let off = 0;
    while (off < st.size) {
      const n = readSync(fd, buf, off, st.size - off, off);
      if (n === 0) break;
      off += n;
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(buf.subarray(0, off));
  } finally {
    closeSync(fd);
  }
}

function writeAtomicSecureFile(destPath: string, content: string, mode = 0o600): void {
  if (!destPath.trim()) throw new Error("Output file path must not be empty");
  const abs = resolve(destPath);
  const dir = dirname(abs);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, `.${basename(abs)}.${randomBytes(6).toString("hex")}.tmp`);
  const flags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (fsConstants.O_NOFOLLOW ?? 0);
  const fd = openSync(tmp, flags, mode);
  try {
    try {
      const buf = Buffer.from(content, "utf8");
      let off = 0;
      while (off < buf.length) {
        off += writeSync(fd, buf, off, buf.length - off);
      }
    } finally {
      closeSync(fd);
    }
    try {
      chmodSync(tmp, mode);
    } catch {
      // Best-effort
    }
    renameSync(tmp, abs);
  } catch (err) {
    try {
      unlinkSync(tmp);
    } catch {
      // Best-effort cleanup
    }
    throw err;
  }
}

const BOOLEAN_FLAGS = new Set(["json", "strict", "version", "help"]);

function parseArgs(argv: string[]): { cmd: string | undefined; positionals: string[]; flags: Record<string, string | boolean> } {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let cmd: string | undefined;

  // Special-case `check-cmd`: ONLY parse leading `--json` or `--` before capturing raw shell command verbatim!
  if (argv[0] === "check-cmd") {
    cmd = "check-cmd";
    let idx = 1;
    while (idx < argv.length) {
      if (argv[idx] === "--json") {
        flags.json = true;
        idx++;
        continue;
      }
      if (argv[idx] === "--") {
        idx++;
        break;
      }
      break;
    }
    for (; idx < argv.length; idx++) positionals.push(argv[idx]!);
    return { cmd, positionals, flags };
  }

  let stopFlags = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!stopFlags && a === "--") {
      stopFlags = true;
      continue;
    }
    if (!stopFlags && (a === "--version" || a === "-v")) {
      flags.version = true;
      continue;
    }
    if (!stopFlags && (a === "--help" || a === "-h")) {
      flags.help = true;
      continue;
    }
    if (!stopFlags && a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq > 2) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const key = a.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          flags[key] = true;
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith("--")) {
            flags[key] = next;
            i++;
          } else {
            flags[key] = true;
          }
        }
      }
      continue;
    }
    if (!cmd) cmd = a;
    else positionals.push(a);
  }
  return { cmd, positionals, flags };
}

function strFlag(flags: Record<string, string | boolean>, name: string): string | undefined {
  const v = flags[name];
  if (v === undefined) return undefined;
  if (typeof v !== "string" || !v.trim()) {
    throw new Error(`Flag '--${name}' requires a non-empty value`);
  }
  return v;
}

function loadLockFile(lockPath?: string): ReleaseLockFile | null {
  if (!lockPath) return null;
  const raw = readFileSafeText(lockPath, 1024 * 1024);
  const parsed = parseStrictJson(raw) as ReleaseLockFile;
  if (!parsed || parsed.schemaVersion !== "reflatch.release.v1") {
    throw new Error(`Invalid .reflatch/release.lock schemaVersion in '${lockPath}'`);
  }
  return parsed;
}

function detectEcosystem(filename: string, explicit?: string): "npm" | "pypi-wheel" | "pypi-sdist" {
  if (explicit === "npm" || explicit === "pypi-wheel" || explicit === "pypi-sdist") return explicit;
  const lower = filename.toLowerCase();
  if (lower.endsWith(".whl")) return "pypi-wheel";
  if (lower.endsWith(".tgz")) return "npm";
  if (lower.endsWith(".tar.gz")) return "pypi-sdist";
  throw new Error(`Cannot infer ecosystem for '${filename}'. Pass --ecosystem npm|pypi-wheel|pypi-sdist.`);
}

async function auditSingleArtifactFile(
  filePath: string,
  opts: {
    ecosystem?: string;
    headPackageJsonText?: string;
    headPyprojectTomlText?: string;
    lockFile: ReleaseLockFile | null;
    targetRegistryHost?: string;
  }
): Promise<ArtifactAuditReport> {
  const bytes = readFileSafeBytes(filePath);
  const filename = basename(filePath);
  const eco = detectEcosystem(filename, opts.ecosystem);
  if (eco === "npm") {
    return auditNpmTarball(bytes, {
      filename,
      headPackageJsonText: opts.headPackageJsonText,
      lockFile: opts.lockFile,
      targetRegistryHost: opts.targetRegistryHost,
    });
  }
  if (eco === "pypi-wheel") {
    return auditPyPiWheel(bytes, {
      filename,
      headPyprojectTomlText: opts.headPyprojectTomlText,
      lockFile: opts.lockFile,
    });
  }
  return auditPyPiSdist(bytes, {
    filename,
    headPyprojectTomlText: opts.headPyprojectTomlText,
    lockFile: opts.lockFile,
  });
}

function printReportHuman(r: ArtifactAuditReport): void {
  const badge = r.verdict === "ALLOW" ? "ALLOW" : r.verdict === "HOLD_APPROVAL" ? "HOLD" : "BLOCK";
  console.log(
    `[${badge}] ${r.filename} (${r.ecosystem}) | pkg=${r.packageName ?? "?"}@${r.version ?? "?"} | score=${r.riskScore}/100 | findings=${r.blockCount}B/${r.warnCount}W`
  );
  console.log(`       sha256=${r.artifactSha256} | merkle=${r.entriesMerkleRoot.slice(0, 16)}... | mode=${r.parityMode}`);
  for (const f of r.findings) {
    console.log(`       - [${f.severity.toUpperCase()}] ${f.code} (${f.target}): ${f.reason}`);
  }
}

function printHelp(): void {
  console.log(`RefLatch v${VERSION} — npm / PyPI / Git Outbound Release & Artifact Airlock

Usage:
  reflatch demo
  reflatch check <file...> [--head-pkg package.json] [--head-pyproject pyproject.toml]
                           [--lock .reflatch/release.lock] [--ecosystem npm|pypi-wheel|pypi-sdist]
                           [--registry-host registry.npmjs.org] [--sarif out.sarif] [--json] [--strict]
  reflatch check-git-pkt <pkt-file> [--lock .reflatch/release.lock] [--json]
  reflatch check-cmd "<shell command>" [--json]
  reflatch hook-claude                               (reads Claude Code PreToolUse JSON on stdin)
  reflatch export-otlp <file...> [--out otlp.json] [--head-pkg package.json] [--head-pyproject pyproject.toml]
  reflatch mcp                                       (JSON-RPC 2.0 MCP stdio server, 4 read-only audit tools)
  reflatch keygen [--out ~/.reflatch/keys/approver.json]
  reflatch approve <file...> --key <approver.json> --registry <url> --out <token.json>
                             [--ttl 900] [--head-pkg package.json] [--head-pyproject pyproject.toml]
                             [--lock .reflatch/release.lock] [--note "release v1.0.0"]
  reflatch proxy [--port 8791] [--upstream-npm <url>] [--upstream-pypi <url>] [--upstream-git <url>]
                 [--git-mirror <bare.git>] [--approver-pub <hex>] [--token <token.json>]
                 [--head-pkg package.json] [--head-pyproject pyproject.toml]
                 [--lock .reflatch/release.lock] [--db <state.db>]
  reflatch reconcile [--db <state.db>] [--token-id <id> --slot-id <id> --resolution COMMITTED|DEFINITELY_REJECTED]
  reflatch --version`);
}

async function cmdDemo(): Promise<number> {
  console.log(`RefLatch v${VERSION} — Live Sanitized March 2026 Structural Repro & Control Demo\n`);
  let allMatched = true;
  for (const sc of REPRO_SCENARIOS) {
    const bytes = await sc.buildBytes();
    let report: ArtifactAuditReport;
    if (sc.ecosystem === "npm") {
      report = await auditNpmTarball(bytes, {
        filename: sc.filename,
        headPackageJsonText: sc.headPackageJsonText,
        lockFile: sc.lockFile ?? null,
      });
    } else if (sc.ecosystem === "pypi-wheel") {
      report = await auditPyPiWheel(bytes, {
        filename: sc.filename,
        headPyprojectTomlText: sc.headPyprojectTomlText,
        lockFile: sc.lockFile ?? null,
      });
    } else if (sc.ecosystem === "pypi-sdist") {
      report = await auditPyPiSdist(bytes, {
        filename: sc.filename,
        headPyprojectTomlText: sc.headPyprojectTomlText,
        lockFile: sc.lockFile ?? null,
      });
    } else {
      report = await auditGitReceivePack(bytes, {
        filename: sc.filename,
        lockFile: sc.lockFile ?? null,
      });
    }
    const matched = report.verdict === sc.expectedVerdict;
    if (!matched) allMatched = false;
    console.log(`=== ${sc.title} [${sc.badge}] ===`);
    printReportHuman(report);
    console.log(`       expected=${sc.expectedVerdict} | status=${matched ? "PASS" : "FAIL"}\n`);
  }
  console.log(allMatched ? "RefLatch demo PASSED (4/4 traps blocked, 2/2 clean controls allowed)." : "RefLatch demo FAILED.");
  return allMatched ? 0 : 1;
}

async function main(): Promise<void> {
  const { cmd, positionals, flags } = parseArgs(process.argv.slice(2));

  if (flags.version) {
    console.log(VERSION);
    return;
  }
  if (flags.help || !cmd) {
    printHelp();
    process.exit(cmd ? 0 : 1);
  }

  if (cmd === "demo") {
    process.exit(await cmdDemo());
  }

  if (cmd === "check") {
    if (positionals.length === 0) {
      console.error("Error: reflatch check requires at least one artifact file (.tgz, .whl, .tar.gz).");
      process.exit(1);
    }
    const lockFile = loadLockFile(strFlag(flags, "lock"));
    const headPkgPath = strFlag(flags, "head-pkg");
    const headPyPath = strFlag(flags, "head-pyproject");
    const headPackageJsonText = headPkgPath ? readFileSafeText(headPkgPath) : undefined;
    const headPyprojectTomlText = headPyPath ? readFileSafeText(headPyPath) : undefined;
    const explicitEco = strFlag(flags, "ecosystem");
    const targetRegistryHost = strFlag(flags, "registry-host");
    const strict = Boolean(flags.strict);
    const asJson = Boolean(flags.json);
    const sarifOut = strFlag(flags, "sarif");

    const reports: ArtifactAuditReport[] = [];
    for (const file of positionals) {
      reports.push(
        await auditSingleArtifactFile(file, {
          ecosystem: explicitEco,
          headPackageJsonText,
          headPyprojectTomlText,
          lockFile,
          targetRegistryHost,
        })
      );
    }

    if (sarifOut) {
      const sarif = auditReportsToSarif(reports, VERSION);
      writeAtomicSecureFile(sarifOut, JSON.stringify(sarif, null, 2) + "\n", 0o644);
    }

    if (asJson) {
      console.log(JSON.stringify(reports.length === 1 ? reports[0] : { reports }, null, 2));
    } else {
      for (const r of reports) printReportHuman(r);
    }

    const failed = reports.some(
      (r) => r.verdict === "BLOCK" || (strict && (r.verdict !== "ALLOW" || r.warnCount > 0))
    );
    process.exit(failed ? 1 : 0);
  }

  if (cmd === "check-git-pkt") {
    if (positionals.length !== 1) {
      console.error("Error: reflatch check-git-pkt requires exactly one pkt-line file.");
      process.exit(1);
    }
    const lockFile = loadLockFile(strFlag(flags, "lock"));
    const bytes = readFileSafeBytes(positionals[0]!);
    const report = await auditGitReceivePack(bytes, { filename: basename(positionals[0]!), lockFile });
    if (flags.json) console.log(JSON.stringify(report, null, 2));
    else printReportHuman(report);
    process.exit(report.verdict === "ALLOW" ? 0 : 1);
  }

  if (cmd === "check-cmd") {
    const shellCmd = positionals.join(" ").trim();
    if (!shellCmd) {
      console.error("Error: reflatch check-cmd requires a shell command string.");
      process.exit(1);
    }
    const rep = auditReleaseShellCommand(shellCmd);
    if (flags.json) {
      console.log(JSON.stringify(rep, null, 2));
    } else {
      console.log(`[${rep.verdict}] analyzed ${rep.segmentsAnalyzed} segment(s) | findings=${rep.blockCount}B/${rep.warnCount}W`);
      for (const f of rep.findings) {
        console.log(`  - [${f.severity.toUpperCase()}] ${f.code}: ${f.reason}`);
      }
    }
    process.exit(rep.verdict === "ALLOW" ? 0 : 1);
  }

  if (cmd === "hook-claude") {
    // Claude Code PreToolUse stdin JSON hook (fail-closed on malformed JSON or blocked release commands!)
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of process.stdin) {
      const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += b.byteLength;
      if (total > 2 * 1024 * 1024) {
        console.log(
          JSON.stringify({
            hookSpecificOutput: {
              hookEventName: "PreToolUse",
              permissionDecision: "deny",
              permissionDecisionReason: "RefLatch: PreToolUse payload exceeded 2 MiB limit (fail-closed).",
            },
          })
        );
        process.exit(0);
      }
      chunks.push(b);
    }
    let raw: string;
    try {
      raw = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)).trim();
    } catch {
      console.log(
        JSON.stringify({
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "deny",
            permissionDecisionReason: "RefLatch: Invalid UTF-8 in PreToolUse stdin (fail-closed).",
          },
        })
      );
      process.exit(0);
    }
    let commandStr = "";
    try {
      const parsed = parseStrictJson(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("PreToolUse payload must be a JSON object");
      }
      const pObj = parsed as { tool_name?: unknown; tool_input?: unknown };
      const isBashTool = pObj.tool_name === "Bash" || pObj.tool_name === "bash" || pObj.tool_name === undefined;
      if (pObj.tool_input !== undefined) {
        if (!pObj.tool_input || typeof pObj.tool_input !== "object" || Array.isArray(pObj.tool_input)) {
          throw new Error("tool_input must be a JSON object");
        }
        const ti = pObj.tool_input as { command?: unknown };
        if (ti.command !== undefined) {
          if (typeof ti.command !== "string") {
            throw new Error("tool_input.command must be a string");
          }
          commandStr = ti.command;
        } else if (isBashTool) {
          throw new Error("Bash tool_input missing string command");
        }
      } else if (isBashTool) {
        throw new Error("Bash PreToolUse payload missing tool_input");
      }
    } catch (err) {
      console.log(
        JSON.stringify({
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "deny",
            permissionDecisionReason: `RefLatch: Invalid PreToolUse stdin (${err instanceof Error ? err.message : String(err)}) — fail-closed.`,
          },
        })
      );
      process.exit(0);
    }
    if (!commandStr) process.exit(0);
    const rep = auditReleaseShellCommand(commandStr);
    if (rep.verdict !== "ALLOW") {
      console.log(
        JSON.stringify({
          hookSpecificOutput: {
            hookEventName: "PreToolUse",
            permissionDecision: "deny",
            permissionDecisionReason: `RefLatch blocked release command (${rep.findings[0]?.code ?? rep.verdict}): ${rep.findings[0]?.reason ?? "denied"}`,
          },
        })
      );
    }
    process.exit(0);
  }

  if (cmd === "export-otlp") {
    if (positionals.length === 0) {
      console.error("Error: reflatch export-otlp requires at least one artifact file.");
      process.exit(1);
    }
    const lockFile = loadLockFile(strFlag(flags, "lock"));
    const headPkgPath = strFlag(flags, "head-pkg");
    const headPyPath = strFlag(flags, "head-pyproject");
    const headPackageJsonText = headPkgPath ? readFileSafeText(headPkgPath) : undefined;
    const headPyprojectTomlText = headPyPath ? readFileSafeText(headPyPath) : undefined;
    const reports: ArtifactAuditReport[] = [];
    for (const file of positionals) {
      reports.push(
        await auditSingleArtifactFile(file, {
          ecosystem: strFlag(flags, "ecosystem"),
          headPackageJsonText,
          headPyprojectTomlText,
          lockFile,
        })
      );
    }
    const otlp = await buildRefLatchOtlpTrace(reports, { toolVersion: VERSION });
    const out = strFlag(flags, "out");
    const text = JSON.stringify(otlp, null, 2) + "\n";
    if (out) {
      writeAtomicSecureFile(out, text, 0o644);
      console.log(`Wrote W3C OTLP trace (${reports.length + 1} spans) to ${resolve(out)}`);
    } else {
      process.stdout.write(text);
    }
    return;
  }

  if (cmd === "mcp") {
    startRefLatchMcpStdioServer();
    return;
  }

  if (cmd === "keygen") {
    const outPath = strFlag(flags, "out") ?? join(homedir(), ".reflatch", "keys", "approver.json");
    const kp = await generateEd25519KeyPair();
    writeAtomicSecureFile(
      outPath,
      JSON.stringify(
        {
          schemaVersion: "reflatch.approver-key.v1",
          createdAt: new Date().toISOString(),
          publicKeyHex: kp.publicKeyHex,
          keyFingerprint: kp.keyFingerprint,
          privateKeyHex: kp.privateKeyHex,
        },
        null,
        2
      ) + "\n",
      0o600
    );
    console.log(`Generated Ed25519 approver keypair (mode 0600): ${resolve(outPath)}`);
    console.log(`publicKeyHex:   ${kp.publicKeyHex}`);
    console.log(`keyFingerprint: ${kp.keyFingerprint}`);
    return;
  }

  if (cmd === "approve") {
    if (positionals.length === 0) {
      console.error("Error: reflatch approve requires one or more artifact files.");
      process.exit(1);
    }
    const keyPath = strFlag(flags, "key");
    const registry = strFlag(flags, "registry");
    const outPath = strFlag(flags, "out");
    if (!keyPath || !registry || !outPath) {
      console.error("Error: --key, --registry, and --out are required for reflatch approve.");
      process.exit(1);
    }
    const ttlSec = Number(strFlag(flags, "ttl") ?? "900");
    const lockFile = loadLockFile(strFlag(flags, "lock"));
    const headPkgPath = strFlag(flags, "head-pkg");
    const headPyPath = strFlag(flags, "head-pyproject");
    const headPackageJsonText = headPkgPath ? readFileSafeText(headPkgPath) : undefined;
    const headPyprojectTomlText = headPyPath ? readFileSafeText(headPyPath) : undefined;

    const keyObj = parseStrictJson(readKeyFileStrict0600(keyPath)) as {
      privateKeyHex?: string;
      publicKeyHex?: string;
    };
    if (!keyObj.privateKeyHex) throw new Error(`Missing privateKeyHex in '${keyPath}'`);
    const derived = await derivePublicKeyHexFromPrivate(keyObj.privateKeyHex);
    if (keyObj.publicKeyHex && keyObj.publicKeyHex.toLowerCase() !== derived.publicKeyHex.toLowerCase()) {
      throw new Error("Key file publicKeyHex does not match live Ed25519 derivation from privateKeyHex");
    }

    const slots: ReleaseManifestArtifactSlot[] = [];
    let pkgName = "";
    let pkgVer = "";
    for (let i = 0; i < positionals.length; i++) {
      const f = positionals[i]!;
      const rep = await auditSingleArtifactFile(f, {
        ecosystem: strFlag(flags, "ecosystem"),
        headPackageJsonText,
        headPyprojectTomlText,
        lockFile,
      });
      if (rep.verdict === "BLOCK") {
        printReportHuman(rep);
        console.error(`Refusing to sign manifest token: artifact '${f}' was BLOCKED.`);
        process.exit(1);
      }
      const thisPkg = rep.packageName ?? rep.filename;
      const thisVer = rep.version ?? "0.0.0";
      if (!pkgName) {
        pkgName = thisPkg;
        pkgVer = thisVer;
      } else if (
        thisPkg.toLowerCase().replace(/[-_.]+/g, "-") !== pkgName.toLowerCase().replace(/[-_.]+/g, "-") ||
        thisVer.toLowerCase() !== pkgVer.toLowerCase()
      ) {
        throw new Error(
          `Refusing mixed multi-artifact manifest approval: '${f}' (${thisPkg}@${thisVer}) != '${pkgName}@${pkgVer}'`
        );
      }
      slots.push({
        slotId: `${rep.ecosystem}:${i}:${rep.filename}`,
        ecosystem: rep.ecosystem as "npm" | "pypi-wheel" | "pypi-sdist",
        filename: rep.filename,
        artifactSha256: rep.artifactSha256,
        sriSha512: rep.sriSha512,
        manifestSha256: rep.manifestSha256 ?? rep.artifactSha256,
        entriesMerkleRoot: rep.entriesMerkleRoot,
      });
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const token = await signReleaseManifestToken(
      {
        tokenId: `rfm_${randomUUID()}`,
        registryOrigin: registry,
        packageName: pkgName,
        version: pkgVer,
        artifacts: slots,
        issuedAtSec: nowSec,
        expiresAtSec: nowSec + ttlSec,
        nonce: randomBytes(16).toString("hex"),
        approverNote: strFlag(flags, "note"),
      },
      keyObj.privateKeyHex,
      nowSec
    );
    writeAtomicSecureFile(outPath, JSON.stringify(token, null, 2) + "\n", 0o600);
    console.log(`Signed reflatch.manifest.v2 token (${slots.length} slot(s)): ${resolve(outPath)}`);
    console.log(`tokenId=${token.payload.tokenId} | registry=${token.payload.registryOrigin} | expiresAt=${token.payload.expiresAtSec}`);
    return;
  }

  if (cmd === "proxy") {
    const port = Number(strFlag(flags, "port") ?? "8791");
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error(`Invalid --port '${String(flags.port)}' (expected integer 0..65535)`);
    }
    const dbPath = strFlag(flags, "db") ?? resolveDefaultStateDbPath(process.cwd());
    const store = new RefLatchStore(dbPath);
    const lockFile = loadLockFile(strFlag(flags, "lock"));
    const headPkgPath = strFlag(flags, "head-pkg");
    const headPyPath = strFlag(flags, "head-pyproject");
    const tokenPath = strFlag(flags, "token");
    const activeManifestToken = tokenPath
      ? (parseStrictJson(readFileSafeText(tokenPath, 512 * 1024)) as SignedReleaseManifestToken)
      : null;
    const receiptKeyPath = strFlag(flags, "receipt-key");
    let receiptSigningKeyHex: string | undefined;
    if (receiptKeyPath) {
      const rk = parseStrictJson(readKeyFileStrict0600(receiptKeyPath)) as { privateKeyHex?: string };
      if (!rk.privateKeyHex) throw new Error(`Missing privateKeyHex in --receipt-key '${receiptKeyPath}'`);
      receiptSigningKeyHex = rk.privateKeyHex;
    }

    const running = await startRefLatchProxy({
      port,
      store,
      upstreamNpmUrl: strFlag(flags, "upstream-npm"),
      upstreamPyPiUrl: strFlag(flags, "upstream-pypi"),
      upstreamGitUrl: strFlag(flags, "upstream-git"),
      gitMirrorRepoDir: strFlag(flags, "git-mirror"),
      approverPublicKeyHex: strFlag(flags, "approver-pub"),
      activeManifestToken,
      proxyAuthToken: strFlag(flags, "auth-token"),
      receiptSigningKeyHex,
      headPackageJsonText: headPkgPath ? readFileSafeText(headPkgPath) : undefined,
      headPyprojectTomlText: headPyPath ? readFileSafeText(headPyPath) : undefined,
      lockFile,
    });
    console.log(`RefLatch v${VERSION} loopback airlock listening on ${running.baseUrl}`);
    console.log(`State DB: ${store.dbPath}`);
    process.on("SIGINT", async () => {
      await running.close();
      store.close();
      process.exit(0);
    });
    return;
  }

  if (cmd === "reconcile") {
    const dbPath = strFlag(flags, "db") ?? resolveDefaultStateDbPath(process.cwd());
    const store = new RefLatchStore(dbPath);
    try {
      const tokenId = strFlag(flags, "token-id");
      const slotId = strFlag(flags, "slot-id");
      const resolution = strFlag(flags, "resolution");
      if (tokenId && slotId && (resolution === "COMMITTED" || resolution === "DEFINITELY_REJECTED")) {
        const res = store.reconcileSlot(tokenId, slotId, resolution, strFlag(flags, "note") ?? "cli-reconcile");
        if (!res.ok) {
          console.error(`Reconcile failed: ${res.reason}`);
          process.exit(1);
        }
        console.log(`Reconciled ${tokenId}/${slotId}: ${res.previousStatus} -> ${resolution}`);
        return;
      }
      const pending = store.listAmbiguousSlots();
      if (flags.json) {
        console.log(JSON.stringify(pending, null, 2));
      } else if (pending.length === 0) {
        console.log("No AMBIGUOUS_TIMEOUT or PENDING_FORWARD slots require reconciliation.");
      } else {
        for (const s of pending) {
          console.log(
            `[${s.status}] token=${s.tokenId} slot=${s.slotId} file=${s.filename} http=${s.httpStatus ?? "EOF"} err=${s.lastError ?? "-"}`
          );
        }
      }
    } finally {
      store.close();
    }
    return;
  }

  console.error(`Unknown command '${cmd}'. Run 'reflatch --help' for usage.`);
  process.exit(1);
}

main().catch((err) => {
  console.error(`RefLatch error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
