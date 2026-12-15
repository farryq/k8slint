import { describe, expect, it } from "vitest";
import { generateHardenedSecurityContextPatch } from "../src/index.js";

describe("k8slint v0.6.0 generateHardenedSecurityContextPatch", () => {
  it("generates a Kustomize strategic merge patch with non-root & drop ALL capabilities", () => {
    const patch = generateHardenedSecurityContextPatch("payments-api", "server");
    expect(patch).toContain("name: payments-api");
    expect(patch).toContain("runAsNonRoot: true");
    expect(patch).toContain("allowPrivilegeEscalation: false");
    expect(patch).toContain("readOnlyRootFilesystem: true");
    expect(patch).toContain("- ALL");
  });
});
