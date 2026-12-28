/**
 * RefLatch v1.1.0 — W3C Trace-Correlated OpenTelemetry (OTLP/HTTP JSON) Trace Exporter.
 * Enforces uint64 nanosecond bounds, BigInt span cursor arithmetic, collision-free traceIds,
 * and strict parent-span enclosure across all child spans.
 */

import { sha256Hex } from "./canonical.ts";
import type { ArtifactAuditReport } from "./types.ts";

// Max safe millisecond timestamp leaving headroom for child spans inside uint64 nanoseconds (18,446,744,073,709,551,615 ns)
const MAX_OTLP_MS = 18_446_744_073_000;

export interface RefLatchOtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: Array<{ key: string; value: { stringValue?: string; intValue?: string; boolValue?: boolean } }>;
  status: { code: 0 | 1 | 2; message?: string };
}

export interface RefLatchOtlpTraceBundle {
  resourceSpans: Array<{
    resource: { attributes: Array<{ key: string; value: { stringValue?: string; intValue?: string; boolValue?: boolean } }> };
    scopeSpans: Array<{
      scope: { name: string; version: string };
      spans: RefLatchOtlpSpan[];
    }>;
  }>;
}

export async function buildRefLatchOtlpTrace(
  reports: ArtifactAuditReport[],
  opts: { serviceName?: string; timestampMs?: number; toolVersion?: string; traceSeed?: string } = {}
): Promise<RefLatchOtlpTraceBundle> {
  const toolVersion = opts.toolVersion ?? "1.1.0";
  const rawTs = opts.timestampMs;
  const floorTs = rawTs !== undefined && Number.isFinite(rawTs) ? Math.floor(rawTs) : Date.now();
  const safeBaseMs =
    Number.isSafeInteger(floorTs) && floorTs >= 0 && floorTs <= MAX_OTLP_MS
      ? floorTs
      : Math.min(MAX_OTLP_MS, Math.max(0, Date.now()));

  const seedPayload = JSON.stringify({
    v: 1,
    ts: safeBaseMs,
    traceSeed: opts.traceSeed ?? "",
    reports: reports.map((r) => [r.ecosystem, r.filename, r.artifactSha256, r.entriesMerkleRoot, r.verdict, r.parityMode]),
  });
  const traceId = (await sha256Hex(`reflatch.otlp.trace.v1:${seedPayload}`)).slice(0, 32);
  const rootSpanId = (await sha256Hex(`reflatch.otlp.root:${traceId}`)).slice(0, 16);

  const anyBlock = reports.some((r) => r.verdict === "BLOCK");
  const childSpans: RefLatchOtlpSpan[] = [];
  const baseNs = BigInt(safeBaseMs) * 1_000_000n;
  let cursorNs = baseNs + 1_000_000n;

  for (let i = 0; i < reports.length; i++) {
    const r = reports[i]!;
    const spanId = (await sha256Hex(`reflatch.otlp.art:${traceId}:${i}:${r.artifactSha256}:${r.verdict}`)).slice(0, 16);
    const startNs = cursorNs;
    const endNs = startNs + BigInt(Math.max(1, r.findings.length + 1)) * 1_000_000n;
    cursorNs = endNs + 1_000_000n;

    const firstBlockReason =
      r.findings.find((f) => f.severity === "block")?.reason ?? r.findings[0]?.reason ?? "Release artifact blocked";

    childSpans.push({
      traceId,
      spanId,
      parentSpanId: rootSpanId,
      name: `reflatch.audit.${r.ecosystem}`,
      kind: 1,
      startTimeUnixNano: startNs.toString(),
      endTimeUnixNano: endNs.toString(),
      attributes: [
        { key: "reflatch.ecosystem", value: { stringValue: r.ecosystem } },
        { key: "reflatch.filename", value: { stringValue: r.filename } },
        { key: "reflatch.verdict", value: { stringValue: r.verdict } },
        { key: "reflatch.risk_score", value: { intValue: String(r.riskScore) } },
        { key: "reflatch.block_count", value: { intValue: String(r.blockCount) } },
        { key: "reflatch.warn_count", value: { intValue: String(r.warnCount) } },
        { key: "reflatch.artifact_sha256", value: { stringValue: r.artifactSha256 } },
        { key: "reflatch.entries_merkle_root", value: { stringValue: r.entriesMerkleRoot } },
        { key: "reflatch.parity_mode", value: { stringValue: r.parityMode } },
      ],
      status: r.verdict === "BLOCK" ? { code: 2, message: firstBlockReason } : { code: 1 },
    });
  }

  const rootEndNs = cursorNs > baseNs + 2_000_000n ? cursorNs + 1_000_000n : baseNs + 2_000_000n;
  const rootSpan: RefLatchOtlpSpan = {
    traceId,
    spanId: rootSpanId,
    name: "reflatch.release_airlock",
    kind: 1,
    startTimeUnixNano: baseNs.toString(),
    endTimeUnixNano: rootEndNs.toString(),
    attributes: [
      { key: "reflatch.artifact_count", value: { intValue: String(reports.length) } },
      { key: "reflatch.passed", value: { boolValue: !anyBlock } },
    ],
    status: anyBlock ? { code: 2, message: "One or more release artifacts blocked" } : { code: 1 },
  };

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            { key: "service.name", value: { stringValue: opts.serviceName ?? "reflatch-release-airlock" } },
            { key: "service.version", value: { stringValue: toolVersion } },
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@reflatch/core.otlp", version: toolVersion },
            spans: [rootSpan, ...childSpans],
          },
        ],
      },
    ],
  };
}
