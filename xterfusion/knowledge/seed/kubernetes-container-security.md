# Kubernetes and Container Security Review

Review clusters and workloads you are authorized to test. Prefer reading manifests and API objects over active exploitation, and never disrupt production workloads.

## Cluster entry points

- [ ] Identify the API server endpoint, authentication method and whether anonymous auth is disabled.
- [ ] Check the public exposure of the API server, kubelet ports (10250/10255) and dashboards.
- [ ] Verify TLS, audit logging and etcd encryption configuration.
- [ ] Enumerate namespaces and service accounts with read-only credentials.

```bash
kubectl auth can-i --list
kubectl get namespaces
kubectl get clusterserviceaccounts -A 2>/dev/null | head -20
```

## Workload review

- [ ] Flag pods running as root, privileged containers and `hostPID`/`hostNetwork`/`hostIPC`.
- [ ] Check for `hostPath` mounts of sensitive paths (`/var/run/docker.sock`, `/etc`, `/root`).
- [ ] Flag missing `runAsNonRoot`, missing `readOnlyRootFilesystem` and added capabilities.
- [ ] Check seccomp/AppArmor profiles and whether they are enforced.
- [ ] Review liveness/readiness probes and resource limits for denial-of-service resilience.

```bash
kubectl get pods -A -o json | jq -r '
  .items[] | select(.spec.hostNetwork or .spec.hostPID)
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

## RBAC and identity

- [ ] Find ClusterRoleBindings to `cluster-admin` and wildcard verbs/resources.
- [ ] Check whether default service accounts are bound to broad roles.
- [ ] Review token automounting and projected token audience/lifetime.
- [ ] Look for secrets readable by broad groups and CI runners.
- [ ] Check cloud workload identity mappings (IRSA, Workload Identity) for over-privileged roles.

## Secrets and configuration

- [ ] Enumerate Secrets visibility and whether they are mounted where not needed.
- [ ] Check ConfigMaps and Helm values for plaintext credentials and debug endpoints.
- [ ] Verify image pull secrets and registry trust policies.
- [ ] Review admission controllers: PodSecurity standards, OPA/Gatekeeper, Kyverno policies.

## Supply chain and runtime

- [ ] Check image provenance: unsigned images, `latest` tags and mutable digests.
- [ ] Look for registries without image scanning or with public push access.
- [ ] Review network policies: default-allow east-west traffic and metadata service reachability.
- [ ] Check the CNI and ingress for known vulnerable versions in scope.
- [ ] Verify runtime detection: Falco or equivalent alerts for shell spawns and privileged mounts.

## Escalation paths to document

- [ ] Pod create with `serviceAccountName: cluster-admin` where RBAC permits.
- [ ] Secret read leading to cloud credentials or registry tokens.
- [ ] `hostPath` write leading to node compromise in a lab cluster.
- [ ] Kubelet exec/port-forward access from the network.

## Reporting

- [ ] Present the manifest excerpt or live object that demonstrates the misconfiguration.
- [ ] Separate configuration hardening findings from exploitable escalation paths.
- [ ] Recommend Pod Security Admission, least-privilege RBAC and network segmentation.
- [ ] Include remediation verification commands the platform team can run after the fix.
