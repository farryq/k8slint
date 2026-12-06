import { describe, expect, it } from "vitest";
import { buildDemoReport, formatSarif, lintK8sYaml } from "../src/index.js";

describe("k8slint v0.2.0", () => {
  it("catches all 12 security, RBAC, capability, and readiness rules in demo", () => {
    const report = buildDemoReport();
    const rules = report.findings.map((f) => f.rule);

    expect(report.scannedManifests).toBe(2);
    expect(rules).toContain("K8S001-PRIVILEGED");
    expect(rules).toContain("K8S002-HOST-NAMESPACE");
    expect(rules).toContain("K8S003-HOSTPATH-VOLUME");
    expect(rules).toContain("K8S004-RUN-AS-ROOT");
    expect(rules).toContain("K8S005-LATEST-IMAGE");
    expect(rules).toContain("K8S006-MISSING-LIMITS");
    expect(rules).toContain("K8S007-MISSING-PROBES");
    expect(rules).toContain("K8S008-PRIV-ESCALATION");
    expect(rules).toContain("K8S009-READONLY-ROOTFS");
    expect(rules).toContain("K8S010-WILDCARD-RBAC");
    expect(rules).toContain("K8S011-AUTOMOUNT-SA-TOKEN");
    expect(rules).toContain("K8S012-DANGEROUS-CAPS");
  });

  it("passes a hardened production Deployment with zero findings and supports inline suppression", () => {
    const clean = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
        - name: web
          # k8slint-disable-next-line K8S005-LATEST-IMAGE
          image: myorg/web:latest
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 512Mi
          readinessProbe:
            httpGet:
              path: /ready
              port: 8080
          livenessProbe:
            httpGet:
              path: /health
              port: 8080
`;
    const { manifests, findings } = lintK8sYaml(clean);
    expect(manifests).toBe(1);
    expect(findings).toHaveLength(0);
  });

  it("emits valid SARIF 2.1.0 output", () => {
    const sarif = JSON.parse(formatSarif(buildDemoReport()));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].tool.driver.name).toBe("k8slint");
  });
});
