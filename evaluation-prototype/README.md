# CoDA evaluation prototype

This directory preserves the evaluation snapshot used for the final manuscript
revision. It is separate from the reconstructed reference implementation in
`src/`.

The snapshot contains the Docker Compose deployment, CoDA services, controlled
flat, UCAN-style, and ZCAP-LD-style baselines, delegation-depth and behavioral
benchmark drivers, four-VM deployment templates, and the final retained local
measurements. The UCAN-style and ZCAP-LD-style services are controlled
implementations of the compared delegation properties; they are not official
UCAN or ZCAP-LD software distributions.

The fixed capability-signing strings in the services are test fixtures for an
isolated evaluation environment. They are not production credentials. Runtime
keys, generated payloads, local environment files, and machine-specific
addresses are intentionally excluded from version control.

Use `deployment/multivm/multivm.env.example` as the template for distributed
deployment. Do not commit the resulting `multivm.env` file.

## Distributed four-VM deployment

The evaluated deployment used Plant, Vendor, Security, and Gateway VMs. Clone
the repository at the same path on the first three VMs, then start the services
from the `evaluation-prototype` directory:

```bash
docker compose -f deployment/multivm/compose-plant.yml up -d --build
docker compose -f deployment/multivm/compose-vendor.yml up -d --build
docker compose -f deployment/multivm/compose-security.yml up -d --build
```

The Plant VM runs Factory A. The Vendor VM runs CoDA, UCAN-style, and ZCAP-LD-
style authorization services. The Security VM runs OPA and the append-only
accountability service. The Gateway VM routes the three isolated domain
networks and applies the controlled delay and loss profiles documented in
`deployment/multivm/GATEWAY.md`.

The distributed comparative benchmark prints its JSON summary to standard
output. Preserve a run explicitly, for example:

```bash
PROFILE=clean python3 benchmark_compare_distributed.py \
  | tee evaluation/results/distributed-clean.json
```

The behavioral and revocation drivers write raw data and summaries under
`evaluation/results/unique_coda/`. The archived files in that directory are the
non-sensitive VM results retained for the final manuscript revision. Historical
terminal output for the network-profile latency table was not retained on the
VM; the committed driver and Gateway profile scripts allow those measurements
to be repeated.
