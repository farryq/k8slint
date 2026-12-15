import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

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

export interface K8sLintOptions {
  ignoreRules?: string[];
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
const RBAC_KINDS = new Set(["Role", "ClusterRole"]);

function parseDisabledRules(commentLine: string): Set<string> | null {
  const m = commentLine.match(/k8slint-disable(?:-next-line|-line)?(?:\s+([A-Z0-9,\s_-]+))?/i);
  if (!m) return null;
  if (!m[1] || !m[1].trim()) return new Set(["*"]);
  return new Set(
    m[1]
      .split(/[,\s]+/)
      .map((r) => r.trim().toUpperCase())
      .filter(Boolean)
  );
}

export function lintK8sYaml(
  content: string,
  fileLabel = "deployment.yaml",
  options: K8sLintOptions = {}
): { manifests: number; findings: K8sFinding[] } {
  const findings: K8sFinding[] = [];
  const ignoredSet = new Set((options.ignoreRules ?? []).map((r) => r.toUpperCase()));
  const allLines = content.split(/\r?\n/);

  const suppressedAtLine = new Map<number, Set<string>>();
  allLines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    if (/k8slint-disable-next-line/i.test(raw)) {
      const rules = parseDisabledRules(raw);
      if (rules) suppressedAtLine.set(lineNo + 1, rules);
    } else if (/k8slint-disable-line/i.test(raw)) {
      const rules = parseDisabledRules(raw);
      if (rules) suppressedAtLine.set(lineNo, rules);
    }
  });

  const push = (f: K8sFinding) => {
    const ruleUpper = f.rule.toUpperCase();
    if (ignoredSet.has(ruleUpper)) return;
    const lineSup = suppressedAtLine.get(f.line);
    if (lineSup && (lineSup.has("*") || lineSup.has(ruleUpper))) return;
    findings.push(f);
  };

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
      const isRbac = RBAC_KINDS.has(kind);

      docLines.forEach((raw, idx) => {
        const lineNo = lineOffset + idx;
        const trimmed = raw.trim();
        if (!trimmed || trimmed.startsWith("#")) return;

        if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
          push({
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
          push({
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
          push({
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
          push({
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
          push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S004-RUN-AS-ROOT",
            severity: "high",
            message: "Workload explicitly allows running as root (UID 0).",
            fix: "Set securityContext.runAsNonRoot: true and a non-zero runAsUser (e.g. 1000).",
          });
        }

        if (/^-\s*["']?(?:SYS_ADMIN|NET_ADMIN|ALL|SYS_PTRACE)["']?\b/.test(trimmed)) {
          push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S012-DANGEROUS-CAPS",
            severity: "critical",
            message: `Dangerous Linux capability (${trimmed.replace(/^-\s*/, "")}) granted to container.`,
            fix: "Drop ALL capabilities and add only minimal required ones.",
          });
        }

        if (/^namespace\s*:\s*["']?default["']?\b/i.test(trimmed)) {
          push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S013-DEFAULT-NAMESPACE",
            severity: "medium",
            message: 'Manifest explicitly targets the "default" namespace.',
            fix: "Deploy workloads into a dedicated, RBAC-scoped namespace.",
          });
        }

        if (/^hostPort\s*:\s*\d+/i.test(trimmed)) {
          push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S015-HOST-PORT",
            severity: "high",
            message: "Container binds a hostPort, restricting scheduling and exposing node ports.",
            fix: "Expose the workload via a Kubernetes Service / Ingress instead of hostPort.",
          });
        }

        if (/^allowPrivilegeEscalation\s*:\s*true\b/i.test(trimmed)) {
          push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S016-ALLOW-PRIVILEGE-ESCALATION",
            severity: "high",
            message: "Container explicitly permits allowPrivilegeEscalation: true.",
            fix: "Set securityContext.allowPrivilegeEscalation: false.",
          });
        }

        if (/\/var\/run\/docker\.sock/.test(trimmed)) {
          push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S017-MOUNT-DOCKER-SOCK",
            severity: "critical",
            message: "Mounting /var/run/docker.sock grants full root control over the Kubernetes node.",
            fix: "Remove docker.sock hostPath mounts; use Kaniko/BuildKit for in-cluster image builds.",
          });
        }

        if (kind === "Deployment" && /^replicas\s*:\s*1\b/.test(trimmed)) {
          push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S014-SINGLE-REPLICA",
            severity: "low",
            message: "Deployment sets replicas: 1 (single point of failure during node drains/rollouts).",
            fix: "Use replicas >= 2 with a PodDisruptionBudget for production services.",
          });
        }

        if (isRbac && /(?:resources|verbs)\s*:\s*\[\s*["']?\*["']?\s*\]|^-\s*["']\*["']\s*$/.test(trimmed)) {
          push({
            file: fileLabel,
            line: lineNo,
            kind,
            rule: "K8S010-WILDCARD-RBAC",
            severity: "critical",
            message: `${kind} grants wildcard (*) permissions, violating least privilege.`,
            fix: "Enumerate explicit resources and minimal verbs (e.g. get, list, watch).",
          });
        }

        const imgMatch = trimmed.match(/^(?:-\s*)?image\s*:\s*["']?([^\s"'#]+)["']?/);
        if (imgMatch && isWorkload) {
          const img = imgMatch[1];
          if (img.endsWith(":latest") || (!img.includes(":") && !img.includes("@sha256:"))) {
            push({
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
            push({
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
          push({
            file: fileLabel,
            line: lineOffset,
            kind,
            rule: "K8S006-MISSING-LIMITS",
            severity: "high",
            message: `${kind} has no resources.limits defined (risk of node OOM / noisy neighbor).`,
            fix: "Define resources.requests and resources.limits for CPU and memory.",
          });
        }

        if (!/^\s*readOnlyRootFilesystem\s*:\s*true\b/m.test(doc)) {
          push({
            file: fileLabel,
            line: lineOffset,
            kind,
            rule: "K8S009-READONLY-ROOTFS",
            severity: "medium",
            message: `${kind} does not set readOnlyRootFilesystem: true.`,
            fix: "Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for writable temp dirs.",
          });
        }

        if (!/^\s*automountServiceAccountToken\s*:\s*false\b/m.test(doc)) {
          push({
            file: fileLabel,
            line: lineOffset,
            kind,
            rule: "K8S011-AUTOMOUNT-SA-TOKEN",
            severity: "low",
            message: `${kind} automatically mounts the Kubernetes service account token.`,
            fix: "Set spec.automountServiceAccountToken: false if the pod does not call the K8s API.",
          });
        }

        if (PROBE_KINDS.has(kind)) {
          if (!/^\s*readinessProbe\s*:/m.test(doc) || !/^\s*livenessProbe\s*:/m.test(doc)) {
            push({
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
    low: 0,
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

export function auditPath(targetPath: string, options: K8sLintOptions = {}): K8sReport {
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
    const res = lintK8sYaml(text, rel, options);
    manifests += res.manifests;
    findings.push(...res.findings);
  }

  return buildReport(findings, files.length, manifests);
}

export function generateHardenedSecurityContextPatch(
  deploymentName = "my-app",
  containerName = "app"
): string {
  return `apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${deploymentName}
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: ${containerName}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
`;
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
            capabilities:
              add:
                - SYS_ADMIN
      volumes:
        - name: host-root
          hostPath:
            path: /var/log
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overly-broad
rules:
  - apiGroups: [""]
    resources: ["*"]
    verbs: ["*"]
`;
  const res = lintK8sYaml(demoYaml, "k8s/deployment.yaml");
  return buildReport(res.findings, 1, res.manifests);
}
