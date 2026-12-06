import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium";

export interface K8sFinding {
  file: string;
  line: number;
  kind: string;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface K8sReport {
  scannedFiles: number;
  scannedManifests: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: K8sFinding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__"]);
const WORKLOAD_KINDS = new Set([
  "Deployment",
  "StatefulSet",
  "DaemonSet",
  "Pod",
  "Job",
  "CronJob",
  "ReplicaSet",
]);
const PROBE_KINDS = new Set(["Deployment", "StatefulSet", "DaemonSet"]);

export function lintK8sYaml(
  content: string,
  fileLabel = "deployment.yaml"
): { manifests: number; findings: K8sFinding[] } {
  const findings: K8sFinding[] = [];
  const rawDocs = content.split(/^---\s*$/m);
  let lineOffset = 1;
  let manifests = 0;

  for (const doc of rawDocs) {
    const docLines = doc.split(/\r?\n/);
    const kindMatch = doc.match(/^\s*kind\s*:\s*([A-Za-z0-9_-]+)/m);
    const hasApi = /^\s*apiVersion\s*:/m.test(doc);

    if (kindMatch && hasApi) {
      manifests++;
      const kind = kindMatch[1];
      const isWorkload = WORKLOAD_KINDS.has(kind);

      docLines.forEach((raw, idx) => {
        const lineNo = lineOffset + idx;
        const trimmed = raw.trim();
        if (!trimmed || trimmed.startsWith("#")) return;

        if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
          findings.push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S001-PRIVILEGED",
            severity: "critical",
            message: "Container runs in privileged mode with full host kernel access.",
            fix: "Set securityContext.privileged: false and drop ALL capabilities.",
          });
        }

        if (/^(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b/i.test(trimmed)) {
          findings.push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S002-HOST-NAMESPACE",
            severity: "critical",
            message: `Sharing host namespace (${trimmed}) breaks pod isolation.`,
            fix: "Remove hostNetwork/hostPID/hostIPC unless strictly required for CNI/system daemons.",
          });
        }

        if (/^hostPath\s*:/i.test(trimmed)) {
          findings.push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S003-HOSTPATH-VOLUME",
            severity: "high",
            message: "hostPath volume exposes host filesystem to the container.",
            fix: "Use emptyDir, ConfigMap, Secret, or a PersistentVolumeClaim instead.",
          });
        }

        if (/^allowPrivilegeEscalation\s*:\s*true\b/i.test(trimmed)) {
          findings.push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S008-PRIV-ESCALATION",
            severity: "high",
            message: "allowPrivilegeEscalation: true permits setuid/setgid privilege escalation.",
            fix: "Set securityContext.allowPrivilegeEscalation: false.",
          });
        }

        if (/^runAsUser\s*:\s*0\b/i.test(trimmed) || /^runAsNonRoot\s*:\s*false\b/i.test(trimmed)) {
          findings.push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S004-RUN-AS-ROOT",
            severity: "high",
            message: "Workload explicitly allows running as root (UID 0).",
            fix: "Set securityContext.runAsNonRoot: true and a non-zero runAsUser (e.g. 1000).",
          });
        }

        const imgMatch = trimmed.match(/^(?:-\s*)?image\s*:\s*["']?([^\s"'#]+)["']?/);
        if (imgMatch && isWorkload) {
          const img = imgMatch[1];
          if (img.endsWith(":latest") || (!img.includes(":") && !img.includes("@sha256:"))) {
            findings.push({
              file: fileLabel,
              line: lineNo,
              kind,
              rule: "K8S005-LATEST-IMAGE",
              severity: "medium",
              message: `Unpinned container image "${img}" risks non-deterministic rollouts.`,
              fix: "Pin an immutable semantic version tag or @sha256 digest.",
            });
          }
        }
      });

      if (isWorkload) {
        if (!/^\s*runAsNonRoot\s*:\s*true\b/m.test(doc) && !/^\s*runAsUser\s*:\s*[1-9]\d*/m.test(doc)) {
          if (!findings.some((f) => f.file === fileLabel && f.rule === "K8S004-RUN-AS-ROOT" && f.line >= lineOffset)) {
            findings.push({
              file: fileLabel,
              line: lineOffset,
              kind,
              rule: "K8S004-RUN-AS-ROOT",
              severity: "high",
              message: `${kind} does not enforce runAsNonRoot: true in securityContext.`,
              fix: "Add pod/container securityContext: { runAsNonRoot: true }.",
            });
          }
        }

        if (!/^\s*limits\s*:/m.test(doc)) {
          findings.push({
            file: fileLabel,
            line: lineOffset,
            kind,
            rule: "K8S006-MISSING-LIMITS",
            severity: "high",
            message: `${kind} has no resources.limits defined (risk of node OOM / noisy neighbor).`,
            fix: "Define resources.requests and resources.limits for CPU and memory.",
          });
        }

        if (PROBE_KINDS.has(kind)) {
          if (!/^\s*readinessProbe\s*:/m.test(doc) || !/^\s*livenessProbe\s*:/m.test(doc)) {
            findings.push({
              file: fileLabel,
              line: lineOffset,
              kind,
              rule: "K8S007-MISSING-PROBES",
              severity: "medium",
              message: `${kind} is missing readinessProbe and/or livenessProbe.`,
              fix: "Configure readinessProbe and livenessProbe for zero-downtime rollouts.",
            });
          }
        }
      }
    }

    lineOffset += docLines.length;
  }

  return { manifests, findings };
}

export function buildReport(
  findings: K8sFinding[],
  scannedFiles: number,
  scannedManifests: number
): K8sReport {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
  };
  for (const f of findings) bySeverity[f.severity]++;
  return {
    scannedFiles,
    scannedManifests,
    totalFindings: findings.length,
    bySeverity,
    findings,
  };
}

export function auditPath(targetPath: string): K8sReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];

  if (stat.isFile()) {
    files.push(abs);
  } else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile() && /\.ya?ml$/i.test(entry.name)) {
          files.push(full);
        }
      }
    };
    walk(abs);
  }

  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: K8sFinding[] = [];
  let manifests = 0;

  for (const fp of files.sort()) {
    const text = fs.readFileSync(fp, "utf8");
    if (!/^\s*apiVersion\s*:/m.test(text) || !/^\s*kind\s*:/m.test(text)) continue;
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    const res = lintK8sYaml(text, rel);
    manifests += res.manifests;
    findings.push(...res.findings);
  }

  return buildReport(findings, files.length, manifests);
}

export function buildDemoReport(): K8sReport {
  const demoYaml = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-server
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          image: myorg/api:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
      volumes:
        - name: host-root
          hostPath:
            path: /var/log
`;
  const res = lintK8sYaml(demoYaml, "k8s/deployment.yaml");
  return buildReport(res.findings, 1, res.manifests);
}
