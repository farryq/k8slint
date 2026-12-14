import { describe, expect, it } from "vitest";
import { lintK8sYaml } from "../src/auditor.js";

describe("k8slint v0.5.0 rules", () => {
  it("flags K8S016-ALLOW-PRIVILEGE-ESCALATION and K8S017-MOUNT-DOCKER-SOCK", () => {
    const yaml = `apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: app\n      image: node:20\n      securityContext:\n        allowPrivilegeEscalation: true\n  volumes:\n    - name: sock\n      hostPath:\n        path: /var/run/docker.sock\n`;
    const { findings } = lintK8sYaml(yaml, "pod.yaml");
    expect(findings.some((x) => x.rule === "K8S016-ALLOW-PRIVILEGE-ESCALATION")).toBe(true);
    expect(findings.some((x) => x.rule === "K8S017-MOUNT-DOCKER-SOCK")).toBe(true);
  });
});
