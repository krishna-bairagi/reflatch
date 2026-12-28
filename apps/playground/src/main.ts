/**
 * RefLatch v1.0.0 — Zero-Upload Browser Playground (`connect-src 'none'`, zero `innerHTML`).
 * Runs the real `@reflatch/core` engine directly in the browser on both sanitized March 2026
 * structural repro fixtures AND real user-dropped `.tgz` / `.whl` / `.tar.gz` artifacts.
 */

import {
  auditGitReceivePack,
  auditNpmTarball,
  auditPyPiSdist,
  auditPyPiWheel,
  auditReleaseShellCommand,
  auditReportsToSarif,
  generateEd25519KeyPair,
  REPRO_SCENARIOS,
  signReleaseManifestToken,
  verifyReleaseManifestToken,
  type ArtifactAuditReport,
  type ReproScenario,
  type SignedReleaseManifestToken,
} from "../../../packages/core/src/index.ts";

let activeReport: ArtifactAuditReport | null = null;
let lastDroppedFile: { name: string; bytes: Uint8Array } | null = null;
let currentSignedToken: SignedReleaseManifestToken | null = null;
let currentPubKeyHex: string | null = null;

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function renderReport(report: ArtifactAuditReport, noteText: string): void {
  activeReport = report;

  const titleEl = document.getElementById("report-title")!;
  const verdictEl = document.getElementById("report-verdict")!;
  const noteEl = document.getElementById("report-note")!;
  const sarifBtn = document.getElementById("btn-export-sarif") as HTMLButtonElement;

  titleEl.textContent = `${report.filename} (${report.ecosystem}) — ${report.packageName ?? "artifact"}@${report.version ?? "n/a"}`;
  verdictEl.textContent = `${report.verdict} (${report.blockCount}B/${report.warnCount}W)`;
  verdictEl.className = `verdict-pill ${report.verdict}`;
  noteEl.textContent = noteText;
  sarifBtn.disabled = false;

  document.getElementById("m-score")!.textContent = `${report.riskScore} / 100`;
  document.getElementById("m-counts")!.textContent = `${report.blockCount} block · ${report.warnCount} warn`;
  document.getElementById("m-entries")!.textContent = `${report.entryCount} · ${formatBytes(report.totalUncompressedBytes)}`;
  document.getElementById("m-parity")!.textContent = report.parityMode;

  document.getElementById("h-sha256")!.textContent = report.artifactSha256;
  document.getElementById("h-merkle")!.textContent = report.entriesMerkleRoot;
  document.getElementById("h-sri")!.textContent = report.sriSha512 ?? report.manifestSha256 ?? "—";

  const list = document.getElementById("findings-list")!;
  list.replaceChildren();

  if (report.findings.length === 0) {
    const cleanBox = el("div", "finding-item info");
    cleanBox.appendChild(el("div", "finding-code", "ZERO FINDINGS — CLEAN RELEASE ARTIFACT"));
    cleanBox.appendChild(
      el(
        "div",
        "finding-reason",
        "Packed archive passed strict parser-differential checks, hygiene scan, and manifest parity."
      )
    );
    list.appendChild(cleanBox);
    return;
  }

  for (const f of report.findings) {
    const item = el("div", `finding-item ${f.severity}`);
    const head = el("div", "finding-head");
    head.appendChild(el("span", "finding-code", `[${f.severity.toUpperCase()}] ${f.code}`));
    head.appendChild(el("span", "finding-target", f.target));
    item.appendChild(head);
    item.appendChild(el("div", "finding-reason", f.reason));
    item.appendChild(el("div", "finding-fix", `Remediation: ${f.remediation}`));
    list.appendChild(item);
  }
}

async function runScenario(sc: ReproScenario): Promise<void> {
  document.querySelectorAll(".preset-card").forEach((c) => {
    c.classList.toggle("selected", c.getAttribute("data-scenario-id") === sc.id);
  });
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
  renderReport(report, `${sc.badge} — ${sc.threatModelNote}`);
}

async function auditDroppedArtifact(name: string, bytes: Uint8Array): Promise<void> {
  lastDroppedFile = { name, bytes };
  (document.getElementById("btn-reaudit-file") as HTMLButtonElement).disabled = false;

  const headText = (document.getElementById("head-manifest-input") as HTMLTextAreaElement).value.trim();
  const lower = name.toLowerCase();
  let report: ArtifactAuditReport;
  if (lower.endsWith(".whl")) {
    report = await auditPyPiWheel(bytes, {
      filename: name,
      headPyprojectTomlText: headText || undefined,
    });
  } else if (lower.endsWith(".tar.gz")) {
    report = await auditPyPiSdist(bytes, {
      filename: name,
      headPyprojectTomlText: headText || undefined,
    });
  } else if (lower.endsWith(".pkt")) {
    report = await auditGitReceivePack(bytes, { filename: name });
  } else {
    report = await auditNpmTarball(bytes, {
      filename: name,
      headPackageJsonText: headText || undefined,
    });
  }
  renderReport(
    report,
    `Audited local file '${name}' (${formatBytes(bytes.byteLength)}) 100% locally in-browser with zero network calls.`
  );
}

function initTabs(): void {
  const tabs = document.querySelectorAll<HTMLButtonElement>(".tab");
  tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab!;
      tabs.forEach((t) => {
        const isOn = t === btn;
        t.classList.toggle("active", isOn);
        t.setAttribute("aria-selected", String(isOn));
      });
      document.querySelectorAll<HTMLElement>(".panel").forEach((p) => {
        p.classList.toggle("active", p.id === `panel-${target}`);
      });
    });
  });
}

function initPresets(): void {
  const grid = document.getElementById("preset-grid")!;
  grid.replaceChildren();
  for (const sc of REPRO_SCENARIOS) {
    const card = el("button", "preset-card");
    card.type = "button";
    card.setAttribute("data-scenario-id", sc.id);

    const top = el("div", "preset-top");
    top.appendChild(el("span", "preset-badge", sc.badge));
    top.appendChild(
      el("span", `preset-tag ${sc.expectedVerdict === "BLOCK" ? "block" : "allow"}`, sc.expectedVerdict)
    );
    card.appendChild(top);
    card.appendChild(el("div", "preset-title", sc.title));
    card.appendChild(el("div", "preset-desc", sc.summary));

    card.addEventListener("click", () => {
      void runScenario(sc);
    });
    grid.appendChild(card);
  }
}

function initDropzone(): void {
  const dz = document.getElementById("dropzone")!;
  const input = document.getElementById("file-input") as HTMLInputElement;

  const handleFile = async (file: File) => {
    if (file.size > 32 * 1024 * 1024) {
      document.getElementById("report-title")!.textContent = `Rejected '${file.name}' — exceeds 32 MiB browser cap`;
      const verdictEl = document.getElementById("report-verdict")!;
      verdictEl.textContent = "BLOCK (SIZE)";
      verdictEl.className = "verdict-pill BLOCK";
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    await auditDroppedArtifact(file.name, buf);
  };

  dz.addEventListener("click", () => input.click());
  dz.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      input.click();
    }
  });
  input.addEventListener("change", () => {
    if (input.files && input.files[0]) void handleFile(input.files[0]);
  });

  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    const file = e.dataTransfer?.files?.[0];
    if (file) void handleFile(file);
  });

  document.getElementById("btn-reaudit-file")!.addEventListener("click", () => {
    if (lastDroppedFile) void auditDroppedArtifact(lastDroppedFile.name, lastDroppedFile.bytes);
  });
  document.getElementById("btn-clear-head")!.addEventListener("click", () => {
    (document.getElementById("head-manifest-input") as HTMLTextAreaElement).value = "";
  });
}

function initTokenLab(): void {
  const signBtn = document.getElementById("btn-sign-token") as HTMLButtonElement;
  const tamperBtn = document.getElementById("btn-tamper-token") as HTMLButtonElement;
  const statusEl = document.getElementById("token-status")!;
  const preEl = document.getElementById("token-json")!;
  const regInput = document.getElementById("token-registry") as HTMLInputElement;

  signBtn.addEventListener("click", async () => {
    if (!activeReport) {
      statusEl.textContent = "Run an artifact audit first.";
      statusEl.className = "token-status err";
      return;
    }
    try {
      const kp = await generateEd25519KeyPair();
      currentPubKeyHex = kp.publicKeyHex;
      const nowSec = Math.floor(Date.now() / 1000);
      const rand = new Uint8Array(16);
      crypto.getRandomValues(rand);
      const nonce = Array.from(rand, (b) => b.toString(16).padStart(2, "0")).join("");

      if (activeReport.ecosystem === "git") {
        statusEl.textContent =
          "Git receive-pack pushes sign refTransitions (oldOid -> newOid) bound to the exact repo origin via `reflatch approve`; select an npm or PyPI artifact above to mint an artifact-slot token.";
        statusEl.className = "token-status err";
        preEl.textContent = "";
        tamperBtn.disabled = true;
        return;
      }
      const eco = activeReport.ecosystem;
      const tok = await signReleaseManifestToken(
        {
          tokenId: `rfm_web_${nonce.slice(0, 12)}`,
          registryOrigin: regInput.value.trim() || "https://registry.npmjs.org/",
          packageName: activeReport.packageName ?? activeReport.filename,
          version: activeReport.version ?? "1.0.0",
          artifacts: [
            {
              slotId: `${eco}:0:${activeReport.filename}`,
              ecosystem: eco,
              filename: activeReport.filename,
              artifactSha256: activeReport.artifactSha256,
              sriSha512: activeReport.sriSha512,
              manifestSha256: activeReport.manifestSha256 ?? activeReport.artifactSha256,
              entriesMerkleRoot: activeReport.entriesMerkleRoot,
            },
          ],
          issuedAtSec: nowSec,
          expiresAtSec: nowSec + 900,
          nonce,
          approverNote: "Signed locally via Web Crypto Ed25519",
        },
        kp.privateKeyHex,
        nowSec
      );

      currentSignedToken = tok;
      const v = await verifyReleaseManifestToken(tok, {
        expectedPublicKeyHex: kp.publicKeyHex,
        expectedRegistryOrigin: regInput.value.trim() || "https://registry.npmjs.org/",
      });
      statusEl.textContent = v.ok
        ? `VERIFIED Ed25519 reflatch.manifest.v2 (key=${kp.keyFingerprint}, origin=${v.canonicalRegistryOrigin})`
        : `FAILED: ${v.reason}`;
      statusEl.className = `token-status ${v.ok ? "ok" : "err"}`;
      preEl.textContent = JSON.stringify(tok, null, 2);
      tamperBtn.disabled = false;
    } catch (err) {
      statusEl.textContent = `Signing error: ${err instanceof Error ? err.message : String(err)}`;
      statusEl.className = "token-status err";
    }
  });

  tamperBtn.addEventListener("click", async () => {
    if (!currentSignedToken || !currentPubKeyHex) return;
    const tampered: SignedReleaseManifestToken = JSON.parse(JSON.stringify(currentSignedToken));
    tampered.payload.version = `${tampered.payload.version}-tampered`;
    const v = await verifyReleaseManifestToken(tampered, { expectedPublicKeyHex: currentPubKeyHex });
    statusEl.textContent = v.ok
      ? "UNEXPECTED PASS"
      : `TAMPER DETECTED & REJECTED: ${v.reason}`;
    statusEl.className = `token-status ${v.ok ? "ok" : "err"}`;
    preEl.textContent = JSON.stringify(tampered, null, 2);
  });
}

function initSarifDownload(): void {
  document.getElementById("btn-export-sarif")!.addEventListener("click", () => {
    if (!activeReport) return;
    const sarif = auditReportsToSarif([activeReport], "1.1.0");
    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${activeReport.filename}.sarif.json`;
    a.click();
    URL.revokeObjectURL(url);
  });
}

function initHookLab(): void {
  const input = document.getElementById("hook-cmd-input") as HTMLInputElement;
  const statusEl = document.getElementById("hook-status")!;
  const preEl = document.getElementById("hook-json")!;
  const runBtn = document.getElementById("btn-run-hook")!;

  const evaluate = (cmd: string) => {
    const rep = auditReleaseShellCommand(cmd);
    statusEl.textContent =
      rep.verdict === "ALLOW"
        ? `ALLOW (${rep.segmentsAnalyzed} segment(s) analyzed, 0 findings)`
        : `${rep.verdict} (${rep.blockCount}B/${rep.warnCount}W): ${rep.findings[0]?.code} — ${rep.findings[0]?.reason}`;
    statusEl.className = `token-status ${rep.verdict === "ALLOW" ? "ok" : "err"}`;
    preEl.textContent = JSON.stringify(rep, null, 2);
  };

  runBtn.addEventListener("click", () => evaluate(input.value));
  document.querySelectorAll<HTMLButtonElement>("[data-hook-cmd]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cmd = btn.getAttribute("data-hook-cmd") ?? "";
      input.value = cmd;
      evaluate(cmd);
    });
  });
  evaluate(input.value);
}

function boot(): void {
  initTabs();
  initPresets();
  initDropzone();
  initTokenLab();
  initHookLab();
  initSarifDownload();
  if (REPRO_SCENARIOS[0]) {
    void runScenario(REPRO_SCENARIOS[0]);
  }
}

boot();
