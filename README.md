# RefLatch — npm / PyPI / Git Outbound Release & Artifact Airlock

> **Drop your `.tgz`, `.whl`, or `.tar.gz` before it hits npm or PyPI — prove the packed bytes match `HEAD` with zero `.map` source leaks, zero `.pth` startup hijacks, zero phantom deps, and zero tag overwrites.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Zero-Dependency Core](https://img.shields.io/badge/core-zero--dependencies-22c55e.svg)](packages/core)
[![Live Browser Playground](https://img.shields.io/badge/playground-zero--upload%20client--side-38bdf8.svg)](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app)

**[Try the Zero-Upload Browser Playground ->](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app)** (`connect-src 'none'` — works offline with DevTools Network tab blocked; drag & drop any local `.tgz`, `.whl`, or `.tar.gz` with zero uploads).

---

## Why RefLatch Exists

Every dependency scanner (`Socket`, `GuardDog`, `npm audit`, `pip-audit`) inspects packages **coming in**. Almost nobody inspects the **exact packed bytes going out** before `npm publish`, `twine upload`, or `git push --tags` makes a mistake irreversible.

RefLatch enforces deterministic byte-level release invariants across all three outbound release boundaries:

1. **npm `.tgz` & `PUT /<pkg>` wire airlock:** Single-member RFC 1952 gzip + strict tar typeflag allowlist (`0`/`\0`/`5`/`x` only; rejects PAX `size != headerSize`, symlinks, GNU base-256, Windows NTFS trailing dot/space), strict duplicate-key & `__proto__`-rejecting JSON, full `versions[v]` <-> packed `package/package.json` parity (kills Darcy Clarke manifest confusion), strict `sha512-` SRI + `dist.shasum`, blocks `.map`/`.map.json`/`.sourcemap` `sourcesContent` leaks & inline `data:`/`https:` `sourceMappingURL`, blocks unapproved lifecycle scripts (`preinstall`..`postprepare`..`uninstall`), `binding.gyp`/`gypfile: true`/`npm-shrinkwrap.json`/`bundledDependencies`/`directories.bin` shadowing, and enforces semantic `HEAD:package.json` parity (resolving pnpm `workspace:`/`catalog:`/`patch:` and platform `optionalDependencies` with 0% false positives).
2. **PyPI `.whl`, `sdist` (`.tar.gz`) & `POST /legacy/` multipart airlock:** Disjoint non-overlapping ZIP interval verifier (zero polyglot gaps/trailers, complete LFH-vs-CD equality, rejects ZIP64 extra `0x0001` & symlinks), strict RFC 4180 CSV `*.dist-info/RECORD` bijection, default-deny `.pth`/`._pth` unless SHA-256 allowlisted in `.reflatch/release.lock`, scans ALL 5 PEP 427 `.data/` targets (`purelib`, `platlib`, `scripts`, `headers`, `data`), blocks `.pyc`/`.pyo` bytecode & `sitecustomize.py`/stdlib shadowing, audits `sdist` `setup.py`/in-tree `backend-path`/PEP 508 direct URLs + `HEAD:pyproject.toml` parity, and verifies `sha256_digest` + `md5_digest` + `blake2_256_digest` (BLAKE2b-256) on strict single-boundary `multipart/form-data`.
3. **Git Smart HTTP `git-receive-pack` wire airlock:** Strict v0/v1 `pkt-line` parser (allows `0000` flush only; rejects `0001`/`0002`/`0003`/`0004`/uppercase/embedded `\0`, supports SHA-1 & SHA-256), default-deny ALL `-o` `push-options` (`ci.skip`, `ci.variable`), hard-rejects unverified `push-cert`, enforces immutable tags (blocks updates/deletes AND out-of-band delete+recreate via monotonic SQLite watermark), verifies fast-forward branch ancestry via isolated `GIT_QUARANTINE_PATH` + `git index-pack --strict --fix-thin` + `git merge-base --is-ancestor`, and parses Smart HTTP `200 OK` side-band channel 1 (`unpack ok`/`ok`/`ng`) while ignoring channel 2 hook stderr.

---

## Honest Two-Tier Threat Model & Scope

RefLatch is deliberately transparent about what it proves and what it does **not** claim to solve:

- **Tier 1 — Stateless CI Artifact Gate (`reflatch check`):** Runs with zero accounts, zero daemon, and zero required config. Proves **artifact hygiene** (no `.map`, `.pth`, `.pyc`, dotfiles/secrets, parser differentials) and **semantic `HEAD` manifest/dependency/script parity** when `--head-pkg` or `--head-pyproject` is passed. **Compiled `dist/*.js` / `.so` bit-for-bit reproducibility is explicitly out of scope.**
- **Tier 2 — Stateful Loopback Airlock (`reflatch proxy` + `reflatch approve`):** Gates live `npm publish`, `twine upload`, and `git push` behind Ed25519 WYSIWYS semantic release manifest tokens (`reflatch.manifest.v2`, multi-artifact slots, canonical `registryOrigin` binding, max 24h TTL), transactional SQLite slot reservation (`408`/`409`/`499`/`5xx`/EOF lock in `AMBIGUOUS_TIMEOUT` until `reflatch reconcile`), out-of-band tag watermarks, and hash-chained `reflatch.receipt.v1` receipts.
- **Incident Threat-Model Honesty (Sanitized March 2026 Structural Repro Fixtures):**
  - `claude-code@2.1.88` (`.js.map` `sourcesContent` leak): **caught directly in CI** (`reflatch check *.tgz`) before `npm publish`.
  - `litellm@1.82.8` (`.pth` startup hijack), `axios@1.14.1` (phantom dep + `postinstall`), and `trivy-action` (76-tag retag): **caught when inspecting CI/staged build output or gating the publish/push wire** — NOT when an attacker uses stolen maintainer credentials completely off-box. For off-box credential theft, always pair RefLatch with **OIDC Trusted Publishing**, **GitHub Immutable Releases**, and staged publishing (`npm stage download` -> `reflatch check` -> `npm stage approve`).[^1]

[^1]: When running autonomous local coding agents with publish capability, you can also keep long-lived registry credentials out of the agent's environment via a credential-blind proxy such as [ShroudKey](https://github.com/krishna-bairagi/shroudkey).

---

## Quick Start

### Install (SHA-256 Verified)

```sh
curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/reflatch/main/install.sh | sh
reflatch demo
```

### Layer 1: Zero-Config CI Gate (30 Seconds)

```sh
# Audit an npm tarball against committed HEAD package.json (emits SARIF 2.1.0 for GitHub Code Scanning)
npm pack
reflatch check *.tgz --head-pkg package.json --sarif reflatch.sarif.json

# Audit Python wheel + sdist against committed HEAD pyproject.toml
python -m build
reflatch check dist/*.whl dist/*.tar.gz --head-pyproject pyproject.toml --strict
```

### GitHub Actions Drop-In

```yaml
- name: RefLatch Outbound Release Airlock
  uses: krishna-bairagi/reflatch@v1.0.0
  with:
    artifacts: "dist/*.whl dist/*.tar.gz"
    head-pyproject: "pyproject.toml"
    sarif-file: "reflatch.sarif.json"
```

### Layer 2: Ed25519 Semantic Approval + Loopback Proxy

```sh
# 1. Generate approver keypair outside repo cwd (mode 0600)
reflatch keygen

# 2. Audit & mint a single multi-slot Ed25519 manifest token covering BOTH .whl + .tar.gz
reflatch approve dist/*.whl dist/*.tar.gz \
  --key ~/.reflatch/keys/approver.json \
  --registry https://upload.pypi.org/legacy/ \
  --head-pyproject pyproject.toml \
  --out /tmp/release-token.json

# 3. Run hardened 127.0.0.1 loopback proxy & publish through it
reflatch proxy \
  --port 8791 \
  --upstream-pypi https://upload.pypi.org \
  --approver-pub <PUBLIC_KEY_HEX> \
  --token /tmp/release-token.json
```

---

## Competitive Comparison

| Capability | RefLatch | `check-wheel-contents` | `npm pack --dry-run` | `diffoscope` | `Socket` / `GuardDog` | `Sigstore` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| Pre-publish outbound `.tgz` + `.whl` + `.tar.gz` + `git-receive-pack` | **Yes** | Wheel only | File list only | Diff only | Mostly inbound | Signs bytes only |
| Hardened parser-differential guards (PAX, disjoint ZIP, RFC 4180 `RECORD`) | **Yes** | No | No | No | Partial | No |
| Blocks `.js.map` `sourcesContent` + inline `data:` source maps | **Yes** | No | No | Manual | Partial | No |
| Default-deny `.pth` + all 5 PEP 427 `.data/` targets + `.pyc` | **Yes** | Partial | No | Manual | Inbound | No |
| Semantic `HEAD` manifest parity (pnpm `workspace:`/`catalog:` aware) | **Yes** | No | No | No | No | No |
| Wire-level `PUT /<pkg>`, `POST /legacy/` & `git-receive-pack` proxy + Ed25519 slots | **Yes** | No | No | No | No | No |
| Zero-upload browser drag-and-drop inspector (`connect-src 'none'`) | **Yes** | No | No | No | No | No |

---

## Reproducible Benchmarks (`bun run bench`)

Measured locally on Bun 1.5.0 (`bun run bench`):

| Workload | p50 | p95 | Throughput |
| --- | ---: | ---: | ---: |
| `auditNpmTarball` (100 JS files + HEAD parity + RFC 6962 Merkle) | **3.67 ms** | 4.29 ms | 271 ops/s |
| `auditPyPiWheel` (100 PY files + RFC 4180 `RECORD` bijection + Merkle) | **4.86 ms** | 5.81 ms | 203 ops/s |
| `auditGitReceivePack` (76-tag Trivy-class retag wave) | **0.13 ms** | 0.18 ms | 7,156 ops/s |
| Ed25519 `reflatch.manifest.v2` sign + verify | **0.20 ms** | 0.26 ms | 4,627 ops/s |

---

## Verification & Pre-GA Red-Team Hardening

- **43/43 tests (951 assertions)** across unit, **10-Trap / 8-Control precision corpus (100% Recall / 0% FPR)**, **500-iteration seeded Mulberry32 property fuzzer**, **real-client differential E2E** (real `npm pack` scoped >100-char PAX `'x'`, real SHA-1 & SHA-256 `git` thin packs via quarantined `git index-pack --strict --fix-thin`, real Python 3 `zipfile`/`tarfile` multi-slot `504` `AMBIGUOUS_TIMEOUT` + `reconcile`), and **24 independent pre-GA Staff Security Red-Team audit regressions** (`13 P0 + 11 P1` closed prior to `v1.0.0`).

---

## Part of the 7-Layer Autonomous Agent Safety Stack

| Plane | Project | Boundary Protected | Live Playground |
| :---: | --- | --- | --- |
| 1 | [ShroudKey](https://github.com/krishna-bairagi/shroudkey) | Credential-blind outbound HTTP secret vault | [Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| 2 | [AlibiLock](https://github.com/krishna-bairagi/alibilock) | Local MCP / CLI tool-call approval & evidence ledger | [Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| 3 | [RowLatch](https://github.com/krishna-bairagi/rowlatch) | PostgreSQL wire-protocol AST & row-blast-radius gate | [Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| 4 | [IdemSeal](https://github.com/krishna-bairagi/idemseal) | Outbound payment/API idempotency & side-effect airlock | [Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| 5 | [DOMClamp](https://github.com/krishna-bairagi/domclamp) | Browser DOM prompt-injection & exfiltration firewall | [Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| 6 | [PlanLatch](https://github.com/krishna-bairagi/planlatch) | Terraform / OpenTofu plan, state-lock & HCL2 airlock | [Playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) |
| 7 | **RefLatch** (this repo) | npm / PyPI / Git outbound release & artifact airlock | [Playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) |

## License

Apache-2.0 — see [LICENSE](LICENSE).
