import { describe, expect, it } from "vitest";
import { buildDemoReport, lintK8sYaml } from "../src/index.js";

describe("k8slint", () => {
  it("catches privileged, hostNetwork, hostPath, root, latest image, missing limits, missing probes, and privilege escalation", () => {
    const report = buildDemoReport();
    const rules = report.findings.map((f) => f.rule);

    expect(rules).toContain("K8S001-PRIVILEGED");
    expect(rules).toContain("K8S002-HOST-NAMESPACE");
    expect(rules).toContain("K8S003-HOSTPATH-VOLUME");
    expect(rules).toContain("K8S004-RUN-AS-ROOT");
    expect(rules).toContain("K8S005-LATEST-IMAGE");
    expect(rules).toContain("K8S006-MISSING-LIMITS");
    expect(rules).toContain("K8S007-MISSING-PROBES");
    expect(rules).toContain("K8S008-PRIV-ESCALATION");
  });

  it("passes a hardened production Deployment with zero findings", () => {
    const clean = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      containers:
        - name: web
          image: myorg/web:1.4.2
          securityContext:
            allowPrivilegeEscalation: false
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
});
