---
name: kubernetes-container
description: >-
  Kubernetes and container security review: API exposure and RBAC, workload misconfig,
  image and secret hygiene, and safe escape-path validation.
license: Proprietary
compatibility: XterFusion >=0.1; tools kube_hunter, kube_bench, trivy, checkov, sandbox_cmd
allowed-tools:
  - sandbox_cmd
  - kube_hunter
  - kube_bench
  - trivy
  - checkov
metadata:
  tags: [kubernetes, container, docker, cloud-native]
  version: "1.0"
  category: cloud
---

# Kubernetes and Container Playbook

Container assessments focus on what an attacker inside one pod or namespace can reach:
API permissions, mounted secrets, node access, and image trust. Validate each primitive from
inside the workload's own identity; do not rely on your workstation's kubectl context.

## Scope and stop conditions
- Confirm cluster, namespace, and pod scope before running scanners. `kube_hunter` and
  `kube_bench` can be noisy; prefer passive checks first.
- Container escape validation is high risk and approval-gated. Prefer proving the primitives
  (privileged, hostPath, hostPID, docker socket, capabilities) over an actual escape.
- No cluster-admin mutations, no deleting workloads, no reading other tenants' secrets.

## 1. Exposed control-plane discovery
```bash
nmap -Pn -p 6443,8443,10250,10255,2379,2380,30000-32767 -sV -oA .temp/k8s_ports <target>
http_probe(method="GET", path="/version")            # against API server when authorized
http_probe(method="GET", path="/api/v1/namespaces")
```
Check API server anonymous auth, kubelet read-only/anonymous endpoints (`:10255/pods`),
dashboard/ingress exposure, and etcd 2379 from outside (read-only check: version, not keys).

## 2. In-cluster identity and RBAC
```bash
kubectl auth can-i --list
kubectl get sa,secrets,configmaps -o wide
kubectl get rolebindings,clusterrolebindings -A -o wide
```
- Default service account in a namespace is a common over-permission source.
- Hunt RBAC edges: `create pods`, `get secrets` cluster-wide, `impersonate`,
  `bind`/`escalate` on roles, and service account token creation.
- Projected tokens in `/var/run/secrets/kubernetes.io/serviceaccount/`; list readable secrets.

## 3. Workload misconfiguration review
- Security context: `privileged: true`, `allowPrivilegeEscalation`, `hostPID`, `hostNetwork`,
  `hostPath` mounts, `runAsUser: 0`, capabilities (`SYS_ADMIN`, `NET_RAW`, `SYS_PTRACE`).
- Mounted docker/containerd socket (`/var/run/docker.sock`, `/run/containerd/containerd.sock`).
- Namespace hosting: does a workload run in `kube-system` or share the host namespace?
- Use `kube_hunter --active --cidr <in-scope-cidr>` for a broad check, then confirm manually.
- `checkov -d <manifests>` / `trivy config <manifests>` for IaC-level findings.

## 4. Images, registries, and secrets hygiene
- `trivy image <image>` for vulnerable packages and embedded secrets.
- `kubectl get secrets -o json` only within the granted namespace; decode only what evidence
  requires and redact values in reports.
- Check image pull policy/tags (`latest`), signed images, and registry auth misconfiguration.
- Look for secrets in env vars, ConfigMaps, image layers, and CI variables.

## 5. Escape paths (approval gated)
- From inside a pod, prove the node reachability with read-only commands (e.g. list host
  processes if `hostPID`, read a harmless host file if `hostPath`). Do not mount host root or
  modify kubelet config on production.
- Container runtime socket access equals node control; demonstrate read-only daemon info
  (`docker info`, `crictl version`) and stop.
- Kernel/escape CVEs are out of scope; do not run public exploits on shared clusters.

## 6. Evidence and verification
- Record namespace/pod/service account, the manifest fragment that grants the primitive, and
  the exact command/response that proves reach.
- Prefer a screenshot-free textual command: `kubectl auth can-i get secrets --all-namespaces`
  returning `yes` is verifiable evidence.
- Include cluster version and scanner versions in the report.

## Pitfalls
- Your local kubeconfig may have admin rights that the workload does not; always test with the
  workload token or in-cluster shell.
- 403 responses from kubelet may indicate webhook auth, not absence of exposure.
- Trivy findings are version-based, not automatically exploitable; tie them to reachability.
- Managed control planes restrict a lot; note version and provider before claiming missing
  patch levels.
