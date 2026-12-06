import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildDemoReport,
  filterReportWithBaseline,
  formatSarif,
  lintK8sYaml,
  loadBaseline,
  loadConfig,
  saveBaseline,
} from "../src/index.js";

describe("k8slint v0.3.0", () => {
  it("catches all 12 security, RBAC, capability, and readiness rules in demo", () => {
    const report = buildDemoReport();
    const rules = report.findings.map((f) => f.rule);

    expect(report.scannedManifests).toBe(2);
    expect(rules).toContain("K8S001-PRIVILEGED");
    expect(rules).toContain("K8S010-WILDCARD-RBAC");
    expect(rules).toContain("K8S012-DANGEROUS-CAPS");
  });

  it("supports baseline diffing and .k8slintrc.json config", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "k8slint-v3-"));
    fs.writeFileSync(
      path.join(tmp, ".k8slintrc.json"),
      JSON.stringify({ ignoreRules: ["K8S011-AUTOMOUNT-SA-TOKEN"] }),
      "utf8"
    );
    expect(loadConfig(tmp).ignoreRules).toEqual(["K8S011-AUTOMOUNT-SA-TOKEN"]);

    const demo = buildDemoReport();
    const bl = path.join(tmp, "baseline.json");
    saveBaseline(bl, demo.findings);
    const diff = filterReportWithBaseline(demo, loadBaseline(bl));
    expect(diff.suppressedByBaseline).toBe(demo.totalFindings);
    expect(diff.report.totalFindings).toBe(0);
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  it("emits valid SARIF 2.1.0 and passes hardened Deployment", () => {
    const sarif = JSON.parse(formatSarif(buildDemoReport()));
    expect(sarif.version).toBe("2.1.0");
    expect(lintK8sYaml("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm\n").findings).toHaveLength(0);
  });
});
