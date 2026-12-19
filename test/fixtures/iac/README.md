# iac sample

A shop's deployment, deliberately insecure, for the `iac` check: a Kubernetes manifest, a Helm chart, Terraform for
AWS, and a Compose file. `pnpm fixtures iac` assembles it (the `.fixture` suffixes go) into a repository of its own;
then `node <scanboard>/dist/cli.mjs iac` there. Nothing here is meant to be deployed.

- `deploy/k8s/web.yaml`: a Deployment running privileged, as root, on the host's network, with the Docker socket and
  a writable root filesystem, an image tagged `latest`, no resource limits; a NodePort Service.
- `deploy/helm/shop/`: a chart whose values turn off the security context, with a ClusterRole that can do anything.
- `infra/`: an S3 bucket open to the public and unencrypted, SSH and RDP open to the internet, a database reachable
  from it without encryption or backups, an IAM policy with `*` on `*`, a load balancer listening on plain HTTP.
- `docker-compose.yml`: a service for each of scanboard's Compose checks (`rules/compose`): privileged, the Docker
  and Podman sockets (short and long volume syntax), the host's network, PID and IPC namespaces, seccomp unconfined
  from an `x-defaults` anchor, AppArmor and SELinux off, `CAP_SYS_ADMIN`, no `no-new-privileges`; a hardened `api`
  service and an empty `cache` one that give nothing. 12 findings, checked by `pnpm e2e:iac`. Semgrep's Compose rules
  need a `version:` key it doesn't have.
