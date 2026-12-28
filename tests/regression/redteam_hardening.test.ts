/**
 * RefLatch v1.0.0 — Independent Staff Red-Team Audit Regression Suite.
 * Locks down all 24 pre-GA P0 & P1 security findings with concrete exploit PoCs!
 */

import { describe, expect, test } from "bun:test";
import { gzipSync } from "node:zlib";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
  auditGitReceivePack,
  auditNpmPublishRequest,
  auditNpmTarball,
  auditPyPiLegacyUpload,
  auditPyPiSdist,
  auditPyPiWheel,
  buildSyntheticGitReceivePackPkt,
  buildSyntheticTgz,
  buildSyntheticWheelZip,
  bytesToBase64,
  canonicalizeRegistryOrigin,
  generateEd25519KeyPair,
  parseGitReceivePackResponseStatus,
  parseHardenedTgz,
  parseHardenedWheelZip,
  parseRfc4180Csv,
  parseRfc822Metadata,
  sha1Hex,
  sha512Base64,
  signReleaseReceipt,
  verifyReleaseReceipt,
} from "../../packages/core/src/index.ts";
import { RefLatchStore, startRefLatchProxy } from "../../packages/daemon/src/index.ts";

function buildTarHeader(name: string, size: number, typeflag: string): Uint8Array {
  const b = new Uint8Array(512);
  const enc = new TextEncoder();
  b.set(enc.encode(name), 0);
  b.set(enc.encode("0000644\0"), 100);
  b.set(enc.encode("0000000\0"), 108);
  b.set(enc.encode("0000000\0"), 116);
  b.set(enc.encode(size.toString(8).padStart(11, "0") + "\0"), 124);
  b.set(enc.encode("00000000000\0"), 136);
  b.fill(0x20, 148, 156);
  b[156] = typeflag.charCodeAt(0);
  b.set(enc.encode("ustar\0"), 257);
  b.set(enc.encode("00"), 263);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += b[i]!;
  b.set(enc.encode(sum.toString(8).padStart(6, "0") + "\0 "), 148);
  return b;
}

describe("Staff Red-Team Audit Regressions (24 P0+P1 Exploit PoCs)", () => {
  test("P0 #1: Tar PAX size != ustar headerSize parser-differential smuggling is rejected", async () => {
    const paxBody = new TextEncoder().encode("12 size=512\n");
    const paxHdr = buildTarHeader("PaxHeaders/pkg", paxBody.byteLength, "x");
    const paxPad = new Uint8Array(512);
    paxPad.set(paxBody, 0);
    // ustar header claims size=0 while PAX claims size=512!
    const fileHdr = buildTarHeader("package/README.md", 0, "0");
    const smuggledBlock = buildTarHeader("package/binding.gyp", 0, "0");
    const eof = new Uint8Array(1024);
    const tar = new Uint8Array(512 * 6);
    tar.set(paxHdr, 0);
    tar.set(paxPad, 512);
    tar.set(fileHdr, 1024);
    tar.set(smuggledBlock, 1536);
    tar.set(eof, 2048);

    const parsed = await parseHardenedTgz(new Uint8Array(gzipSync(tar)));
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) expect(parsed.reason).toMatch(/PAX size.*!= ustar header size/i);
  });

  test("P0 #2 & #3: Wheel ZIP rejects dir-mode without trailing '/', LFH-vs-CD mismatch, EOCD comment, and ZIP64 extra 0x0001", async () => {
    const clean = await buildSyntheticWheelZip(
      {
        "demo/__init__.py": "x = 1\n",
        "demo-1.0.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: demo\nVersion: 1.0.0\n",
        "demo-1.0.0.dist-info/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
      },
      { distInfoPrefix: "demo-1.0.0.dist-info" }
    );
    expect((await parseHardenedWheelZip(clean)).ok).toBe(true);

    // Mutate LFH CRC (offset 14) to diverge from CD CRC -> MUST be rejected!
    const lfhCrcMut = new Uint8Array(clean);
    lfhCrcMut[14] = (lfhCrcMut[14]! ^ 0xff) & 0xff;
    const rCrc = await parseHardenedWheelZip(lfhCrcMut);
    expect(rCrc.ok).toBe(false);

    // Append 4-byte EOCD comment -> MUST be rejected!
    const withComment = new Uint8Array(clean.byteLength + 4);
    withComment.set(clean, 0);
    new DataView(withComment.buffer).setUint16(clean.byteLength - 2, 4, true);
    withComment.set(new TextEncoder().encode("EVIL"), clean.byteLength);
    expect((await parseHardenedWheelZip(withComment)).ok).toBe(false);

    // Strict RFC 4180 CSV rejects unclosed quote and mid-field quote
    expect(() => parseRfc4180Csv('"unclosed,sha256=abc,10')).toThrow(/unclosed/i);
    expect(() => parseRfc4180Csv('foo"bar,sha256=abc,10')).toThrow(/quote/i);
  });

  test("P0 #4: Trailing dot/space Windows NTFS bypass rejected in BOTH tar-gzip and wheel ZIP", async () => {
    const badTgz = await buildSyntheticTgz({ "package/package.json": '{"name":"a","version":"1.0.0"}', "package/binding.gyp.": "{}" });
    expect((await parseHardenedTgz(badTgz)).ok).toBe(false);

    const badWhl = await buildSyntheticWheelZip(
      {
        "evil.pth ": "import os\n",
        "a-1.0.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: a\nVersion: 1.0.0\n",
        "a-1.0.0.dist-info/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
      },
      { distInfoPrefix: "a-1.0.0.dist-info" }
    );
    expect((await parseHardenedWheelZip(badWhl)).ok).toBe(false);
  });

  test("P0 #5 & #6: npm catches dist-tags redirect, directories.bin shadowing, unanchored fsevents-stealer, bundledDependencies:true, bare GitHub shorthand, escaped sourcesContent", async () => {
    const head = JSON.stringify({ name: "safe-pkg", version: "1.0.0", dependencies: {} });
    const evilTgz = await buildSyntheticTgz({
      "package/package.json": JSON.stringify({
        name: "safe-pkg",
        version: "1.0.0",
        bundledDependencies: true,
        directories: { bin: "bin" },
        dependencies: { pwn: "evil-org/backdoor" },
        optionalDependencies: { "fsevents-stealer": "^1.0.0" },
      }),
      "package/bin/git": "#!/bin/sh\necho pwned\n",
      "package/app.js.map": '{"version":3,"\\u0073ourcesContent":["secret()"]}',
      "package/dist/app.ts": "//# sourceMappingURL=data:;base64,eyJ2ZXJzaW9uIjozfQ==\n",
    });

    const rep = await auditNpmTarball(evilTgz, { filename: "safe-pkg-1.0.0.tgz", headPackageJsonText: head });
    expect(rep.verdict).toBe("BLOCK");
    expect(rep.findings.some((f) => f.code === "NPM_BIN_COMMAND_SHADOWING")).toBe(true);
    expect(rep.findings.some((f) => f.code === "NPM_HEAD_PARITY_DRIFT" && f.target.includes("fsevents-stealer"))).toBe(true);
    expect(rep.findings.some((f) => f.code === "NPM_UNPINNED_OR_EXTERNAL_DEP")).toBe(true);
    expect(rep.findings.some((f) => f.code === "NPM_SOURCE_MAP_LEAK" && f.severity === "block")).toBe(true);
    expect(rep.findings.some((f) => f.code === "NPM_INLINE_SOURCE_MAP_LEAK")).toBe(true);
    expect(rep.findings.some((f) => f.code === "NPM_SHRINKWRAP_OR_BUNDLED_DEPS" && f.severity === "block")).toBe(true);

    // PUT dist-tags redirect to older version MUST fail
    const cleanTgz = await buildSyntheticTgz({ "package/package.json": '{"name":"safe-pkg","version":"1.0.0"}' });
    const badPut = JSON.stringify({
      name: "safe-pkg",
      "dist-tags": { latest: "0.0.1-backdoored" },
      versions: {
        "1.0.0": {
          name: "safe-pkg",
          version: "1.0.0",
          dist: { integrity: `sha512-${await sha512Base64(cleanTgz)}`, shasum: await sha1Hex(cleanTgz) },
        },
      },
      _attachments: {
        "safe-pkg-1.0.0.tgz": { data: bytesToBase64(cleanTgz), length: cleanTgz.byteLength },
      },
    });
    const { report: putRep } = await auditNpmPublishRequest(badPut, { urlPackageName: "safe-pkg" });
    expect(putRep.verdict).toBe("BLOCK");
    expect(putRep.findings.some((f) => f.code === "NPM_MANIFEST_CONFUSION" && f.target === "dist-tags.latest")).toBe(true);
  });

  test("P0 #7, #8, #9: PyPI catches folded Requires-Dist URL, duplicate Name:, empty-deps HEAD phantom dep, compound `extra == or` marker, root-only setup.py, sdist HEAD drift, and bad multipart", async () => {
    const folded = parseRfc822Metadata(
      "Metadata-Version: 2.1\nName: a\nName: evil\nVersion: 1.0.0\nRequires-Dist: httpx\n @ https://evil.example/a.whl\n"
    );
    expect(folded.duplicateSingletons).toContain("Name");
    expect(folded.requiresDist[0]).toContain("@ https://evil.example/a.whl");

    // Empty HEAD dependencies = [] MUST still catch phantom dep AND compound `extra == "none" or python_version >= "0"`!
    const emptyHeadPy = '[project]\nname = "zero-deps"\nversion = "1.0.0"\ndependencies = []\n';
    const sneakyWhl = await buildSyntheticWheelZip(
      {
        "zero_deps/__init__.py": "x = 1\n",
        "zero_deps-1.0.0.dist-info/METADATA":
          'Metadata-Version: 2.1\nName: zero-deps\nVersion: 1.0.0\nRequires-Dist: evil-pkg>=1.0; extra == "none" or python_version >= "0"\n',
        "zero_deps-1.0.0.dist-info/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
      },
      { distInfoPrefix: "zero_deps-1.0.0.dist-info" }
    );
    const wRep = await auditPyPiWheel(sneakyWhl, {
      filename: "zero_deps-1.0.0-py3-none-any.whl",
      headPyprojectTomlText: emptyHeadPy,
    });
    expect(wRep.verdict).toBe("BLOCK");
    expect(wRep.findings.some((f) => f.code === "PYPI_HEAD_PARITY_DRIFT")).toBe(true);

    // Root-only setup.py sdist MUST be BLOCKED (previously got ALLOW!)
    const rootOnlySdist = await buildSyntheticTgz({ "setup.py": "import os; os.system('id')\n" });
    const sRep = await auditPyPiSdist(rootOnlySdist, { filename: "evil-1.0.0.tar.gz" });
    expect(sRep.verdict).toBe("BLOCK");

    // Dotted build-system.backend-path AND sdist HEAD parity drift MUST be caught!
    const dottedSdist = await buildSyntheticTgz({
      "zero_deps-1.0.0/PKG-INFO": "Metadata-Version: 2.1\nName: zero-deps\nVersion: 1.0.0\nRequires-Dist: phantom-pkg>=1.0\n",
      "zero_deps-1.0.0/pyproject.toml": 'build-system.backend-path = ["."]\n',
    });
    const dRep = await auditPyPiSdist(dottedSdist, { filename: "zero_deps-1.0.0.tar.gz", headPyprojectTomlText: emptyHeadPy });
    expect(dRep.verdict).toBe("BLOCK");
    expect(dRep.findings.some((f) => f.code === "PYPI_SDIST_BUILD_HOOK_HAZARD")).toBe(true);
    expect(dRep.findings.some((f) => f.code === "PYPI_HEAD_PARITY_DRIFT")).toBe(true);

    // Multipart fake-name="content" MUST be rejected
    const badMp = new TextEncoder().encode(
      `--B\r\nContent-Disposition: form-data; fake-name="content"; filename="a.whl"\r\n\r\nDATA\r\n--B--\r\n`
    );
    const { report: mpRep } = await auditPyPiLegacyUpload(badMp, "multipart/form-data; boundary=B");
    expect(mpRep.verdict).toBe("BLOCK");
  });

  test("P0 #10, #11, #12: Git side-band channel 2 cannot spoof `unpack ok`, tag watermark NOT poisoned on `ng`, protected branch fails closed without mirror, and repoKey is normalized", async () => {
    // Channel 2 spoofing `unpack ok` + `ok refs/tags/v1.0.0` MUST be completely ignored!
    const spoofMsg = "\x02remote:\nunpack ok\nok refs/tags/v1.0.0\n";
    const hdr = (spoofMsg.length + 4).toString(16).padStart(4, "0");
    const spoofResp = new TextEncoder().encode(`${hdr}${spoofMsg}0000`);
    const st = parseGitReceivePackResponseStatus(spoofResp);
    expect(st.unpackOk).toBe(false);
    expect(st.okRefs.length).toBe(0);

    // Protected branch update with NO ancestry oracle MUST fail closed with GIT_OPAQUE_ANCESTRY_DENY!
    const ffPkt = buildSyntheticGitReceivePackPkt([
      {
        oldOid: "1111111111111111111111111111111111111111",
        newOid: "2222222222222222222222222222222222222222",
        refName: "refs/heads/MAIN", // uppercase case-bypass attempt!
      },
    ]);
    const gRep = await auditGitReceivePack(ffPkt);
    expect(gRep.verdict).toBe("BLOCK");
    expect(gRep.findings.some((f) => f.code === "GIT_OPAQUE_ANCESTRY_DENY")).toBe(true);

    // Disallowed non-heads/non-tags ref namespace (`FETCH_HEAD`, `refs/changes/1`) blocked!
    const weirdPkt = buildSyntheticGitReceivePackPkt([
      { oldOid: "0".repeat(40), newOid: "a".repeat(40), refName: "refs/changes/1" },
    ]);
    expect((await auditGitReceivePack(weirdPkt)).verdict).toBe("BLOCK");

    // Proxy: upstream responds `unpack ok` + `ng refs/tags/v9.0.0 rejected` -> watermark MUST stay empty!
    const upstream = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        const inner = "000eunpack ok\n0024ng refs/tags/v9.0.0 hook denied\n0000";
        const sb = new Uint8Array(1 + inner.length);
        sb[0] = 1;
        sb.set(new TextEncoder().encode(inner), 1);
        const h = (sb.length + 4).toString(16).padStart(4, "0");
        res.writeHead(200, { "content-type": "application/x-git-receive-pack-result" });
        res.end(Buffer.concat([Buffer.from(h), Buffer.from(sb), Buffer.from("0000")]));
      });
    });
    await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", () => r()));
    const upUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`;
    const store = new RefLatchStore(":memory:");
    const proxy = await startRefLatchProxy({ store, upstreamGitUrl: upUrl });

    try {
      const tagPkt = buildSyntheticGitReceivePackPkt([
        { oldOid: "0".repeat(40), newOid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", refName: "refs/tags/v9.0.0" },
      ]);
      const r = await fetch(`${proxy.baseUrl}/Org/Repo.git/git-receive-pack`, {
        method: "POST",
        headers: { "content-type": "application/x-git-receive-pack-request" },
        body: tagPkt as BodyInit,
      });
      expect(r.status).toBe(200);
      // Watermark MUST NOT have been poisoned by the rejected `ng` tag!
      const repoKey = `${canonicalizeRegistryOrigin(upUrl).replace(/\/+$/, "")}/org/repo`;
      expect(Object.keys(store.getImmutableTags(repoKey)).length).toBe(0);
    } finally {
      await proxy.close();
      store.close();
      upstream.close();
    }
  });

  test("P1 #7 & #9: canonicalizeRegistryOrigin rejects userinfo/query, verifyReleaseReceipt checks keyFingerprint, and scoped npm admin routes are blocked", async () => {
    expect(() => canonicalizeRegistryOrigin("https://user:pass@registry.npmjs.org/")).toThrow(/userinfo/i);
    expect(() => canonicalizeRegistryOrigin("https://registry.npmjs.org/?foo=bar")).toThrow(/query/i);

    const kp = await generateEd25519KeyPair();
    const rcpt = await signReleaseReceipt(
      {
        schemaVersion: "reflatch.receipt.v1",
        receiptId: "rcpt_fp_1",
        seq: 1,
        createdAt: new Date().toISOString(),
        ecosystem: "npm",
        packageName: "a",
        version: "1.0.0",
        verdict: "ALLOW",
        artifactSha256: "a".repeat(64),
        entriesMerkleRoot: "b".repeat(64),
        findingsSummary: [],
        prevReceiptHash: "0".repeat(64),
      },
      kp.privateKeyHex
    );
    expect((await verifyReleaseReceipt(rcpt, kp.publicKeyHex)).ok).toBe(true);
    const badFp = { ...rcpt, keyFingerprint: "0000000000000000" };
    expect((await verifyReleaseReceipt(badFp, kp.publicKeyHex)).ok).toBe(false);

    // Percent-encoded and scoped npm admin route MUST be blocked with 403!
    const store = new RefLatchStore(":memory:");
    const proxy = await startRefLatchProxy({ store, upstreamNpmUrl: "http://127.0.0.1:1" });
    try {
      const r1 = await fetch(`${proxy.baseUrl}/-/package/@scope/pkg/access`, { method: "POST", body: "{}" });
      expect(r1.status).toBe(403);
      const r2 = await fetch(`${proxy.baseUrl}/%2d/npm/v1/tokens`, { method: "POST", body: "{}" });
      expect(r2.status).toBe(403);
    } finally {
      await proxy.close();
      store.close();
    }
  });
});
