/**
 * RefLatch v1.0.0 — Packed Artifact Dotfile & High-Confidence Credential Scanner.
 * Tightly scoped to packed-artifact leaks (`.env*`, `.npmrc`, `.pypirc`, PEM private keys, high-confidence live tokens)
 * so benign source code maintains 0% FPR.
 */

import type { ReleaseFinding } from "./types.ts";

const SENSITIVE_FILENAME_RE =
  /(?:^|\/)(?:\.env(?:\.[^/]+)?|\.npmrc|\.yarnrc(?:\.yml)?|\.pypirc|\.netrc|\.aws\/credentials|id_rsa|id_ed25519|id_ecdsa|[^/]+\.(?:pem|p12|pfx|jks|keystore))$/i;

const LIVE_SECRET_RE =
  /(?:sk-ant-(?:api03|admin01|oat01)-[A-Za-z0-9_-]{16,}|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{32,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)/;

const dec = new TextDecoder("utf-8", { fatal: false });

export function scanArtifactEntryHygiene(path: string, bytes: Uint8Array, findings: ReleaseFinding[]): void {
  if (SENSITIVE_FILENAME_RE.test(path)) {
    // Allow explicitly named `.env.example` / `.env.sample` / `.env.template`
    if (!/\.env\.(?:example|sample|template)$/i.test(path)) {
      findings.push({
        code: "ARTIFACT_SENSITIVE_FILE_OR_SECRET",
        severity: "block",
        target: path,
        reason: `Sensitive credential/config file '${path}' is packed inside the release artifact.`,
        remediation: "Exclude via package.json `files` allowlist, `.npmignore`, or `pyproject.toml` wheel/sdist includes and rotate exposed creds.",
      });
      return;
    }
  }

  // Scan text-like files <= 2 MiB for live credential prefixes / private keys
  if (bytes.byteLength > 0 && bytes.byteLength <= 2 * 1024 * 1024) {
    if (/\.(?:png|jpg|jpeg|gif|webp|ico|woff2?|ttf|eot|wasm|so|dylib|dll|pyd|node|bin)$/i.test(path)) return;
    const text = dec.decode(bytes);
    const m = LIVE_SECRET_RE.exec(text);
    if (m) {
      findings.push({
        code: "ARTIFACT_SENSITIVE_FILE_OR_SECRET",
        severity: "block",
        target: path,
        reason: `High-confidence live secret or private key pattern detected inside packed artifact file '${path}'.`,
        remediation: "Remove the secret from the build output and rotate the credential immediately.",
      });
    }
  }
}
