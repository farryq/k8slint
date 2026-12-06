# k8slint

**Zero-dependency local Kubernetes YAML security & production-readiness auditor.**

Catch `privileged: true`, `hostNetwork`/`hostPID`, `hostPath` volumes, root containers, `:latest` images, missing `resources.limits`, missing `readinessProbe`/`livenessProbe`, and `allowPrivilegeEscalation: true` in < 1 second.

## Quick Start

```bash
# Instant zero-config demo
npx @farryq/k8slint --demo

# Audit a Kubernetes manifests directory
npx @farryq/k8slint ./k8s

# CI gate on Critical / High issues
npx @farryq/k8slint ./k8s --fail-on-high --format markdown

# Generate standalone HTML report
npx @farryq/k8slint ./k8s --format html --out k8slint-report.html
```

## GitHub Actions

```yaml
- uses: farryq/k8slint@v0.1.0
  with:
    path: ./k8s
    fail-on-high: "true"
    format: markdown
```

## License

MIT © [farryq](https://github.com/farryq)
