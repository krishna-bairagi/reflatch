/**
 * RefLatch v1.0.0 — npm / PyPI / Git Outbound Release & Artifact Airlock Types.
 */

export type ReleaseVerdict = "ALLOW" | "HOLD_APPROVAL" | "BLOCK";

export type ArtifactEcosystem = "npm" | "pypi-wheel" | "pypi-sdist" | "git";

export type ReleaseFindingCode =
  // Archive / Parser Differential & Anti-Smuggling
  | "ARCHIVE_CORRUPT_OR_BOMB"
  | "ARCHIVE_PARSER_DIFFERENTIAL"
  | "ARCHIVE_PATH_TRAVERSAL_OR_COLLISION"
  | "JSON_DUPLICATE_KEY_SMUGGLING"
  // npm Tarball & Publish Wire
  | "NPM_SOURCE_MAP_LEAK"
  | "NPM_INLINE_SOURCE_MAP_LEAK"
  | "NPM_LIFECYCLE_SCRIPT_HAZARD"
  | "NPM_NATIVE_BUILD_OR_ADDON"
  | "NPM_SHRINKWRAP_OR_BUNDLED_DEPS"
  | "NPM_PRIVATE_PACKAGE_PUBLISH"
  | "NPM_MANIFEST_CONFUSION"
  | "NPM_HEAD_PARITY_DRIFT"
  | "NPM_UNPINNED_OR_EXTERNAL_DEP"
  | "NPM_BIN_COMMAND_SHADOWING"
  | "NPM_SRI_OR_SHASUM_MISMATCH"
  | "NPM_PRIVATE_SCOPE_BLOCKED"
  // PyPI Wheel / Sdist & Multipart Upload Wire
  | "PYPI_PTH_STARTUP_HIJACK"
  | "PYPI_CUSTOMIZE_OR_STDLIB_SHADOW"
  | "PYPI_PRECOMPILED_BYTECODE"
  | "PYPI_DATA_DIR_ESCAPE"
  | "PYPI_RECORD_BIJECTION_FAILED"
  | "PYPI_SDIST_BUILD_HOOK_HAZARD"
  | "PYPI_METADATA_PARITY_MISMATCH"
  | "PYPI_MULTIPART_SMUGGLING"
  | "PYPI_DIGEST_MISMATCH"
  | "PYPI_NATIVE_EXTENSION_UNPINNED"
  | "PYPI_DIRECT_URL_DEP"
  | "PYPI_SCRIPT_COMMAND_SHADOWING"
  | "PYPI_HEAD_PARITY_DRIFT"
  // Secret & Sensitive File Hygiene inside Packed Artifacts
  | "ARTIFACT_SENSITIVE_FILE_OR_SECRET"
  // Git Smart HTTP `git-receive-pack` Ref-Lineage
  | "GIT_PKTLINE_FRAMING_ERROR"
  | "GIT_TAG_OVERWRITE_OR_DELETE"
  | "GIT_BRANCH_NON_FAST_FORWARD"
  | "GIT_DANGEROUS_REF_NAMESPACE"
  | "GIT_PUSH_OPTION_DENIED"
  | "GIT_PUSH_CERT_REJECTED"
  | "GIT_OPAQUE_ANCESTRY_DENY"
  | "GIT_RELEASE_LOCK_WEAKENED";

export interface ReleaseFinding {
  code: ReleaseFindingCode;
  severity: "block" | "warn" | "info";
  target: string;
  reason: string;
  remediation: string;
}

export interface ArchiveEntryMeta {
  path: string;
  size: number;
  sha256: string;
  mode?: number;
}

export interface ArtifactAuditReport {
  schemaVersion: "reflatch.audit.v1";
  ecosystem: ArtifactEcosystem;
  verdict: ReleaseVerdict;
  riskScore: number;
  filename: string;
  packageName?: string;
  version?: string;
  artifactSha256: string;
  sriSha512?: string;
  manifestSha256?: string;
  entriesMerkleRoot: string;
  entryCount: number;
  totalUncompressedBytes: number;
  blockCount: number;
  warnCount: number;
  infoCount: number;
  findings: ReleaseFinding[];
  /** Explicit scope honesty: RefLatch proves manifest/dep/script/hygiene parity, NOT compiled dist/*.js reproducibility. */
  parityMode: "standalone_hygiene" | "head_manifest_parity";
}

/** Git-committed, zero-secret `.reflatch/release.lock` (optional for Layer 1, pinned out-of-band in Layer 2!). */
export interface ReleaseLockFile {
  schemaVersion: "reflatch.release.v1";
  /** Optional map of packageName -> repo subdirectory for monorepo HEAD parity (never guessed!). */
  packages?: Record<
    string,
    {
      repoSubdir?: string;
      allowedRegistryOrigin?: string;
      allowedLifecycleScripts?: string[];
      allowedPthSha256?: Record<string, string>;
      allowedNativeExtensions?: string[];
      allowSourceMaps?: boolean;
      allowedPublishConfigKeys?: string[];
      allowedSetupPySha256?: string;
    }
  >;
  /** Internal scopes/names that MUST NEVER be published to public registries (e.g. `@acme-internal/`). */
  blockedPublicScopes?: string[];
  /** Git ref protection rules. */
  git?: {
    objectFormat?: "sha1" | "sha256";
    protectedBranches?: string[];
    /** Exact `{ "refs/tags/v1.0.0": "<oid>" }` immutable tag pins (catches out-of-band delete+recreate!). */
    immutableTags?: Record<string, string>;
    /** Explicit allowlist of permitted Git push-options (default-deny ALL others!). */
    allowedPushOptions?: string[];
  };
}

/** Multi-artifact slot inside a semantic Ed25519 WYSIWYS Release Manifest Token (fixes twine random-boundary bug!). */
export interface ReleaseManifestArtifactSlot {
  slotId: string;
  ecosystem: "npm" | "pypi-wheel" | "pypi-sdist";
  filename: string;
  artifactSha256: string;
  sriSha512?: string;
  manifestSha256: string;
  entriesMerkleRoot: string;
}

export interface GitRefTransitionSpec {
  refName: string;
  oldOid: string;
  newOid: string;
}

export interface ReleaseManifestTokenPayload {
  schemaVersion: "reflatch.manifest.v2";
  tokenId: string;
  registryOrigin: string;
  packageName: string;
  version: string;
  sourceCommitOid?: string;
  artifacts: ReleaseManifestArtifactSlot[];
  refTransitions?: GitRefTransitionSpec[];
  issuedAtSec: number;
  expiresAtSec: number;
  nonce: string;
  approverNote?: string;
}

export interface SignedReleaseManifestToken {
  payload: ReleaseManifestTokenPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface ReleaseReceiptPayload {
  schemaVersion: "reflatch.receipt.v1";
  receiptId: string;
  seq: number;
  createdAt: string;
  ecosystem: ArtifactEcosystem;
  packageName: string;
  version: string;
  verdict: ReleaseVerdict;
  artifactSha256: string;
  entriesMerkleRoot: string;
  findingsSummary: Array<{ code: ReleaseFindingCode; severity: string; target: string }>;
  prevReceiptHash: string;
}

export interface SignedReleaseReceipt {
  payload: ReleaseReceiptPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}
