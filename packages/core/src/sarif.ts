/**
 * RefLatch v1.0.0 — OASIS SARIF 2.1.0 Exporter for GitHub Code Scanning & CI Artifact Gates.
 */

import type { ArtifactAuditReport, ReleaseFinding } from "./types.ts";

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          shortDescription: { text: string };
          help: { text: string };
          defaultConfiguration: { level: "error" | "warning" | "note" };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: "error" | "warning" | "note";
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
        };
      }>;
      properties: {
        ecosystem: string;
        artifact: string;
        artifactSha256: string;
        remediation: string;
      };
    }>;
  }>;
}

function severityToSarifLevel(sev: ReleaseFinding["severity"]): "error" | "warning" | "note" {
  if (sev === "block") return "error";
  if (sev === "warn") return "warning";
  return "note";
}

export function auditReportsToSarif(reports: ArtifactAuditReport[], toolVersion = "1.0.0"): SarifLog {
  const ruleMap = new Map<
    string,
    {
      id: string;
      shortDescription: { text: string };
      help: { text: string };
      defaultConfiguration: { level: "error" | "warning" | "note" };
    }
  >();

  const results: SarifLog["runs"][0]["results"] = [];

  for (const report of reports) {
    for (const f of report.findings) {
      const level = severityToSarifLevel(f.severity);
      if (!ruleMap.has(f.code)) {
        ruleMap.set(f.code, {
          id: f.code,
          shortDescription: { text: f.code.replace(/_/g, " ") },
          help: { text: f.remediation },
          defaultConfiguration: { level },
        });
      }
      results.push({
        ruleId: f.code,
        level,
        message: { text: f.reason },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: f.target || report.filename,
              },
            },
          },
        ],
        properties: {
          ecosystem: report.ecosystem,
          artifact: report.filename,
          artifactSha256: report.artifactSha256,
          remediation: f.remediation,
        },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "RefLatch",
            version: toolVersion,
            informationUri: "https://github.com/krishna-bairagi/reflatch",
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  };
}
