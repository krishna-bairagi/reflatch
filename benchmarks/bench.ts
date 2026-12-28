#!/usr/bin/env bun
/**
 * RefLatch v1.0.0 — Reproducible Performance Benchmark Suite (`bun run bench [--json]`).
 */

import {
  auditGitReceivePack,
  auditNpmTarball,
  auditPyPiWheel,
  buildSyntheticGitReceivePackPkt,
  buildSyntheticTgz,
  buildSyntheticWheelZip,
  generateEd25519KeyPair,
  signReleaseManifestToken,
  verifyReleaseManifestToken,
} from "../packages/core/src/index.ts";

interface BenchRow {
  name: string;
  iterations: number;
  p50Ms: number;
  p95Ms: number;
  opsPerSec: number;
}

async function bench(name: string, iterations: number, fn: () => Promise<void>): Promise<BenchRow> {
  // Warmup
  for (let i = 0; i < Math.min(5, iterations); i++) await fn();
  const times: number[] = [];
  const t0All = performance.now();
  for (let i = 0; i < iterations; i++) {
    const s = performance.now();
    await fn();
    times.push(performance.now() - s);
  }
  const totalMs = performance.now() - t0All;
  times.sort((a, b) => a - b);
  const p50Ms = times[Math.floor(times.length * 0.5)]!;
  const p95Ms = times[Math.floor(times.length * 0.95)]!;
  return {
    name,
    iterations,
    p50Ms: Number(p50Ms.toFixed(3)),
    p95Ms: Number(p95Ms.toFixed(3)),
    opsPerSec: Math.round((iterations / totalMs) * 1000),
  };
}

async function main(): Promise<void> {
  // 1. 100-file npm tarball
  const npmFiles: Record<string, string> = {
    "package/package.json": JSON.stringify({ name: "@bench/sdk", version: "1.0.0", dependencies: { zod: "^3.24.0" } }),
  };
  for (let i = 0; i < 100; i++) {
    npmFiles[`package/dist/mod_${i}.js`] = `export const mod${i} = (x) => x + ${i};\n`.repeat(12);
  }
  const tgz100 = await buildSyntheticTgz(npmFiles);
  const headPkg = npmFiles["package/package.json"]!;

  // 2. 100-file PyPI wheel with full PEP 427 RECORD bijection
  const whlFiles: Record<string, string> = {
    "bench_pkg-1.0.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: bench-pkg\nVersion: 1.0.0\n",
    "bench_pkg-1.0.0.dist-info/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
  };
  for (let i = 0; i < 100; i++) {
    whlFiles[`bench_pkg/mod_${i}.py`] = `def fn_${i}(x):\n    return x + ${i}\n`.repeat(10);
  }
  const whl100 = await buildSyntheticWheelZip(whlFiles, { distInfoPrefix: "bench_pkg-1.0.0.dist-info" });

  // 3. 76-tag Git receive-pack pkt-line
  const cmds = [];
  for (let i = 0; i < 76; i++) {
    cmds.push({
      oldOid: (i + 1).toString(16).padStart(40, "1"),
      newOid: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
      refName: `refs/tags/v0.${i}.0`,
    });
  }
  const gitPkt76 = buildSyntheticGitReceivePackPkt(cmds, { capabilities: ["report-status"] });

  // 4. Ed25519 manifest token sign + verify
  const kp = await generateEd25519KeyPair();
  const sampleRep = await auditNpmTarball(tgz100, { filename: "sdk-1.0.0.tgz", headPackageJsonText: headPkg });
  const nowSec = Math.floor(Date.now() / 1000);

  const rows: BenchRow[] = [];
  rows.push(
    await bench("auditNpmTarball (100 JS files + HEAD parity + Merkle)", 40, async () => {
      await auditNpmTarball(tgz100, { filename: "sdk-1.0.0.tgz", headPackageJsonText: headPkg });
    })
  );
  rows.push(
    await bench("auditPyPiWheel (100 PY files + RECORD bijection + Merkle)", 40, async () => {
      await auditPyPiWheel(whl100, { filename: "bench_pkg-1.0.0-py3-none-any.whl" });
    })
  );
  rows.push(
    await bench("auditGitReceivePack (76-tag retag wave)", 100, async () => {
      await auditGitReceivePack(gitPkt76, { filename: "trivy-76.pkt" });
    })
  );
  rows.push(
    await bench("Ed25519 reflatch.manifest.v2 sign + verify", 100, async () => {
      const tok = await signReleaseManifestToken(
        {
          tokenId: "rfm_bench_1",
          registryOrigin: "https://registry.npmjs.org/",
          packageName: "@bench/sdk",
          version: "1.0.0",
          artifacts: [
            {
              slotId: "npm:0",
              ecosystem: "npm",
              filename: "sdk-1.0.0.tgz",
              artifactSha256: sampleRep.artifactSha256,
              sriSha512: sampleRep.sriSha512,
              manifestSha256: sampleRep.manifestSha256!,
              entriesMerkleRoot: sampleRep.entriesMerkleRoot,
            },
          ],
          issuedAtSec: nowSec,
          expiresAtSec: nowSec + 600,
          nonce: "0123456789abcdef0123456789abcdef",
        },
        kp.privateKeyHex,
        nowSec
      );
      await verifyReleaseManifestToken(tok, { expectedPublicKeyHex: kp.publicKeyHex, nowSec });
    })
  );

  if (process.argv.includes("--json")) {
    console.log(JSON.stringify({ version: "1.0.0", runtime: `Bun ${Bun.version}`, benchmarks: rows }, null, 2));
    return;
  }

  console.log(`RefLatch v1.0.0 Benchmarks (Bun ${Bun.version})\n`);
  for (const r of rows) {
    console.log(
      `${r.name.padEnd(58)} | p50=${String(r.p50Ms).padStart(6)}ms | p95=${String(r.p95Ms).padStart(6)}ms | ${String(r.opsPerSec).padStart(5)} ops/s`
    );
  }
}

main();
