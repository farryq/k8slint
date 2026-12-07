import { describe, expect, it } from "vitest";
import { lintK8sYaml } from "../src/index.js";

describe("k8slint v0.4.0 reliability & isolation rules", () => {
  it("catches default namespace, single-replica Deployment, and hostPort bindings", () => {
    const yaml = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: default
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: api
          image: org/api:1.0.0
          ports:
            - containerPort: 8080
              hostPort: 8080
`;
    const rules = lintK8sYaml(yaml).findings.map((f) => f.rule);
    expect(rules).toContain("K8S013-DEFAULT-NAMESPACE");
    expect(rules).toContain("K8S014-SINGLE-REPLICA");
    expect(rules).toContain("K8S015-HOST-PORT");
  });
});
