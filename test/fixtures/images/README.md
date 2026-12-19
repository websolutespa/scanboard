# images sample

The images a deployment runs, each past its end of life, for `eol` against endoflife.date's real catalogue:
`pnpm e2e:audit images` (after `pnpm build`) assembles it with `pnpm fixtures images` and checks the findings by ID.
Stored as `*.fixture`, so that this repository's own `eol` and `iac` don't read them. No Dockerfile: the `node-npm`
and `mixed` samples have one, and a `Dockerfile.fixture` is one Trivy reads.

- `compose.yaml`: `redis:5` and `mongo:6` (a tag naming only a major version: every line it covers ended, and the
  line named is the one ending last, 6.0, not the rapid 6.3), `rabbitmq:3-management` and Elastic's Elasticsearch
  7.17 (images endoflife.date has no Docker identifier for, mapped by scanboard), `redis:7` (supported: nothing), a
  built service (nothing: its Dockerfile is read).
- `deploy/k8s/db.yaml`: a StatefulSet on `postgres:12-alpine`, a Deployment on Keycloak 24 from quay.io and Tomcat 8.
- `charts/api`: a Helm chart whose values run Bitnami's PostgreSQL 13 on Debian 11, a subchart running Redis 5.0, an
  empty tag (the chart's `appVersion`) and a template (`{{ … }}`), which give nothing.
