# Changelog

## v1.1.0 — POSIX Agent PreToolUse Hook, W3C OTLP & MCP Server (2026-12-28)

### Added
- **POSIX-Tokenized Agent `PreToolUse` Release Hook (`packages/core/src/shell-hook.ts`, `reflatch check-cmd`, `reflatch hook-claude`):** Intercepts unproxied `npm`/`pnpm`/`yarn`/`bun publish`, npm registry admin mutations, unproxied `twine upload`/`uv publish`/`poetry publish`/`flit`/`hatch`/`maturin publish`, destructive `git push` (`-f`/`--force`/`-fu`/`-df`/`--delete`/`:refs/...`/`+refs/...`/`-o ci.skip`/`-c push.pushOption=...`), and mutable `git tag -f/-d` before execution — with full ANSI-C `$'...'`, `\<LF>` line continuation, nested `$(...)`/backtick, `{ ...; }`, redirection, and wrapper (`env`/`sudo`/`bash -c`/`npx`/`python -m`) awareness at 0% FPR.
- **W3C Trace-Correlated OpenTelemetry Exporter (`packages/core/src/otlp.ts`, `reflatch export-otlp`):** Emits OpenTelemetry `ExportTraceServiceRequest` JSON with `uint64` nanosecond bounds, collision-free `traceId`s, and strict parent-span enclosure.
- **Zero-Dependency JSON-RPC 2.0 MCP Stdio Server (`packages/daemon/src/mcp-server.ts`, `reflatch mcp`):** 4 strictly read-only audit tools (`reflatch_check_shell_command`, `reflatch_audit_artifact_file`, `reflatch_audit_repro_scenario`, `reflatch_list_ambiguous_slots`) with 4 MiB per-line framing & serialized async queue.
- **Live Playground Tab 4 (`Agent PreToolUse Hook Lab`):** Interactive client-side POSIX hook lab (`connect-src 'none'`).
- **2nd Independent Staff Security Red-Team Audit (14/14 Findings Closed before `v1.1.0`):** Closed all P0 & P1 bypasses across shell-hook, OTLP, read-only MCP store access, and CLI argument/stdin handling (38 cumulative red-team fixes on RefLatch; 52/52 tests, 1,080+ assertions).

## v1.0.0 — General Availability (2026-12-28)

### Core Engine (`@reflatch/core` — Zero External Dependencies)
- Strict duplicate-key & `__proto__`-rejecting JSON parser returning `Object.create(null)` (`strict-json.ts`).
- RFC 8785 JCS canonicalization, strict canonical RFC 4648 base64, IEEE 802.3 CRC-32, RFC 6962 `0x00`/`0x01` odd-leaf-safe Merkle trees, and canonical registry origin normalization (`canonical.ts`).
- Hardened single-member RFC 1952 gzip + strict tar typeflag allowlist (`0`/`\0`/`5`/`x`) with PAX `size == headerSize`, `FHCRC` verification, two-zero-block EOF, and Windows NTFS trailing dot/space protection (`tar-gzip.ts`).
- Hardened Python wheel ZIP parser enforcing disjoint non-overlapping `[lfh_start, data_end)` intervals, full LFH-vs-CD equality, raw byte filename & GPBF UTF-8 enforcement, ZIP64 `0x0001` rejection, ancestor file-vs-dir collision guards, and strict RFC 4180 CSV `RECORD` bijection (`wheel-zip.ts`).
- npm `.tgz` & `PUT /<pkg>` wire auditor (`npm-audit.ts`): manifest confusion parity, `sha512-` SRI + `dist.shasum`, `.map`/inline source map leak blocking, lifecycle scripts, `binding.gyp`/`gypfile`/`npm-shrinkwrap.json`/`bundledDependencies`/`directories.bin` shadowing, and pnpm `workspace:`/`catalog:`/`patch:` aware `HEAD` parity.
- PyPI `.whl`, `sdist` (`.tar.gz`) & `POST /legacy/` multipart auditor (`pypi-audit.ts`): default-deny `.pth`/`._pth`, all 5 PEP 427 `.data/` subdirs, `.pyc`/stdlib shadowing, `setup.py`/in-tree `backend-path`/PEP 508 direct URLs, RFC 822 unfolding & duplicate singleton rejection, quote-aware `pyproject.toml` `HEAD` parity, and strict single-boundary multipart parser with `sha256`+`md5`+`blake2b256` verification.
- Git Smart HTTP `git-receive-pack` v0/v1 `pkt-line` auditor (`git-wire.ts`): SHA-1 & SHA-256 support, default-deny `-o` `push-options`, `push-cert` rejection, strict `refs/heads/*` & `refs/tags/*` allowlist, immutable tag protection, and raw-byte side-band channel 1 response parser (ignoring channel 2).
- Web Crypto Ed25519 `reflatch.manifest.v2` semantic release manifest tokens & hash-chained `reflatch.receipt.v1` receipts (`crypto.ts`), OASIS SARIF 2.1.0 exporter (`sarif.ts`), and 6 built-in sanitized March 2026 repro & clean control scenarios (`scenarios.ts`).

### Hardened Daemon (`@reflatch/daemon`)
- External `0700`/`0600` SQLite WAL store (`umask(0o077)`, `secure_delete=ON`, `synchronous=FULL`) with transactional multi-slot state machine (`408`/`409`/`499`/`5xx`/EOF -> `AMBIGUOUS_TIMEOUT` until operator `reconcile`), monotonic out-of-band `immutable_tags` watermark, and serialized hash-chained receipts (`store.ts`).
- Isolated `GIT_QUARANTINE_PATH` + `git index-pack --strict --fix-thin` + `git merge-base --is-ancestor` fast-forward ancestry verifier (`git-quarantine.ts`).
- Hardened `127.0.0.1` loopback proxy with exact `Host` validation, CSRF `Origin`/`Sec-Fetch-*` blocking, dual `CL`/`TE` & duplicate `Content-Type` smuggling rejection, `redirect: "manual"`, hashed `timingSafeEqual` auth, and default-deny npm admin routes (`proxy.ts`).

### CLI, Playground & Security Audit
- `reflatch` CLI (`demo`, `check`, `check-git-pkt`, `keygen`, `approve`, `proxy`, `reconcile`) with `O_NOFOLLOW | O_NONBLOCK` safe reads, `0600` strict key checks, and `O_EXCL | O_NOFOLLOW` atomic writes.
- Zero-upload drag-and-drop browser playground (`connect-src 'none'`, zero `innerHTML`, 32 MiB cap, SARIF export, Ed25519 token tamper lab).
- **24 pre-GA Staff Security Red-Team Audit findings (`13 P0 + 11 P1`) closed** with dedicated exploit PoC regression tests (43/43 tests passing, 951 assertions).
