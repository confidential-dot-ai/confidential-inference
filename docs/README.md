# Confidential Inference Documentation

Start here to understand the security boundary of a Confidential Inference cluster and verify a live deployment from first principles.

## Reading Map

1. **[verification.md](verification.md)** — Step-by-step client verification procedure (release signature, worker launch file, route digest, live allowlist, and TEErminator checks) plus an **Interpreting the Evidence** guide covering Trust Authority boot configuration, operator keys, hostnames, egress, model integrity, GPU attestation, and C8s infrastructure entries.
2. **[threat-model.md](threat-model.md)** — Trust boundary, request path, policy and configuration protection, hardware/storage guarantees, operator authority, and verification limits.
3. **[telemetry-egress.md](telemetry-egress.md)** — Complete inventory of every metric, log event, and usage record that leaves the cluster, the enforcement layers that strip request content and client addresses, and production retention.

## Related References

- **[release/README.md](../release/README.md)** — Framework release build provenance, reproducible chart packaging, allowlist rendering, and C8s version pinning.
- **[api/README.md](../api/README.md)** — Public inference and admin OpenAPI specs, release manifest schemas, port contract ([api/network-ports.yaml](../api/network-ports.yaml)), and metrics contract ([api/observability-metrics.yaml](../api/observability-metrics.yaml)).
- **[Confidential Kubernetes (C8s) documentation](https://github.com/confidential-dot-ai/confidential-kubernetes/tree/main/docs)** — Platform-layer attestation, Trust Authority HA chain (`ta-ha.md`), measurements (`measurements.md`), encrypted volumes (`volumes.md`), and secrets (`secrets.md`).
