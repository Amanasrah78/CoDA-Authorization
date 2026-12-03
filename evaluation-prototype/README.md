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
