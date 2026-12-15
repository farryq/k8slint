# k8slint

**Zero-dependency local Kubernetes YAML security & production-readiness auditor.**

## What's New in v0.2.0

- **SARIF 2.1.0 Output (`--format sarif`)**: Upload directly to GitHub Code Scanning.
- **Inline Suppression (`# k8slint-disable-next-line <RULE>`)** & `--ignore-rule <list>`.
- **4 New Security & RBAC Rules**: `K8S009-READONLY-ROOTFS`, `K8S010-WILDCARD-RBAC` (`Role`/`ClusterRole` `*`), `K8S011-AUTOMOUNT-SA-TOKEN`, `K8S012-DANGEROUS-CAPS` (`SYS_ADMIN`/`NET_ADMIN`/`ALL`).

## Quick Start

```bash
# Instant zero-config demo
npx @farryq/k8slint --demo

# Audit a Kubernetes manifests directory
npx @farryq/k8slint ./k8s --fail-on-high

# Generate SARIF 2.1.0 report
npx @farryq/k8slint ./k8s --format sarif --out k8slint.sarif
```

## License

MIT © [farryq](https://github.com/farryq)


## v0.6.0 Hardened SecurityContext Patch Generator (`--gen-patch`)

Emit a ready-to-apply Kustomize strategic merge patch (`runAsNonRoot`, `readOnlyRootFilesystem`, `drop: ["ALL"]`, `RuntimeDefault` seccomp, and resource limits):

```bash
npx @farryq/k8slint --gen-patch > k8s/security-patch.yaml
```
