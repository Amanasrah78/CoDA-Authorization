# CoDA Authorization

Reference implementation of **CoDA: Bounded Chain-of-Delegation Authorization for Cross-Domain Industrial Digital Twin Agents**.

CoDA provides bounded delegated authorization for cross-domain Industrial Digital Twin (IDT) agents. Delegated authority is represented as an explicit Chain of Delegation (CoD), validated before a relying domain issues a short-lived runtime capability.

## Research Artifact Status

This repository contains two complementary research artifacts:

- `src/`, `tests/`, and `experiments/` provide a **reconstructed reference implementation derived from the manuscript specification**. The original prototype source used for the manuscript's historical measurements was not available when this implementation was assembled. Its benchmark scripts generate fresh measurements on the machine where they are executed and must not be represented as reproducing those historical measurements.
- `evaluation-prototype/` preserves the evaluation snapshot used for the final manuscript revision. It includes the Docker Compose deployment, controlled flat, UCAN-style, and ZCAP-LD-style baselines, behavioral and scalability benchmarks, four-VM deployment templates, and retained non-sensitive results.

The UCAN-style and ZCAP-LD-style services are controlled implementations of the delegation properties evaluated in the revision. They are not official UCAN or ZCAP-LD software distributions. No manuscript latency values are hard-coded into either artifact.

## CoDA Authorization Model

For a Chain of Delegation:

```text
CoD = (d1, d2, ..., dn)
```

the relying domain validates:

- Ed25519 delegation signatures;
- credential temporal validity;
- revocation status;
- delegator-to-delegatee continuity;
- maximum CoD depth;
- per-hop remaining-depth decrement;
- monotonic scope reduction;
- inherited usage constraints;
- inherited contextual constraints;
- trusted root authority.

The effective delegated scope is:

```text
Sigma_eff = intersection(Sigma_1, ..., Sigma_n)
```

A relying-domain policy is then evaluated against the authorization request.

If authorization succeeds, CoDA issues a short-lived JWT capability satisfying:

```text
Sigma_cap subseteq Sigma_eff
```

The capability is cryptographically bound to the validated delegation chain through:

```text
h_CoD = SHA256(d1 || d2 || ... || dn)
```

Capability verification also enforces nonce freshness. A capability nonce is consumed after successful verification, so reuse of the same capability is rejected as a replay.

Revocation of an upstream delegation invalidates capabilities derived from the affected CoD.

## Authorization Pipeline

```text
Signed Chain of Delegation
        |
        v
DID / Ed25519 verification
        |
        v
CoD constraint validation
        |
        v
Effective scope derivation
        |
        v
Relying-domain policy
        |
        v
Short-lived JWT capability
        |
        v
Post-authorization commitment
```

Ledger anchoring is deliberately separated from the online authorization predicate.

## Repository Structure

```text
src/coda/
    authorization.py   End-to-end authorization orchestration
    capability.py      JWT capability issuance, verification, and replay protection
    credentials.py     Delegation signing and CoD digest
    crypto.py          Ed25519 and SHA-256 utilities
    did.py             DID verification-key registry
    ledger.py          Commitment-ledger abstraction
    models.py          Core CoDA data structures
    policy.py          Local and OPA policy engines
    revocation.py      Delegation revocation registry
    service.py         FastAPI relying-domain interface
    validator.py       Chain-of-Delegation validation

policy/
    coda.rego          OPA relying-domain authorization policy

examples/
    demo.py            Three-hop CoDA demonstration

experiments/
    authorization_latency.py
    phase_breakdown.py
    same_stack_baseline.py
    revocation_scalability.py
    replay_ablation.py
    benchmark_common.py
    concurrent_authorization.py

results/
    authorization_latency.csv
    authorization_latency_local.csv
    authorization_latency_opa.csv
    same_stack_baseline.csv
    revocation_scalability.csv
    replay_ablation.csv
    concurrent_authorization.csv
    concurrent_authorization_trials.csv
    concurrent_authorization_highload_confirm.csv
    concurrent_authorization_highload_confirm_trials.csv

tests/
    Core, authorization, REST, OPA, and integration tests

evaluation-prototype/
    Dockerized final-revision evaluation snapshot
    Controlled flat, UCAN-style, and ZCAP-LD-style baselines
    Local and distributed benchmark drivers
    Four-VM deployment and network-profile scripts
    Retained non-sensitive final-revision results

docker-compose.yml     Local OPA deployment
CITATION.cff           Software citation metadata
SECURITY.md            Security policy and reporting guidance
```

## Requirements

- Python 3.9+
- Docker and Docker Compose for live OPA experiments

Python dependencies include:

- cryptography
- PyJWT
- FastAPI
- Uvicorn
- HTTPX
- pytest

## Installation

Clone the repository:

```bash
git clone https://github.com/Amanasrah78/CoDA-Authorization.git
cd CoDA-Authorization
```

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the project:

```bash
python -m pip install --upgrade pip setuptools wheel
python -m pip install -e ".[test]"
```

## Functional Validation

Run the complete test suite:

```bash
python -m pytest -v
```

The tests cover:

- valid one-hop delegation;
- valid two-hop delegation;
- valid three-hop delegation;
- maximum-depth enforcement;
- per-hop depth-decrement enforcement;
- scope-expansion attempts;
- broken delegation continuity;
- reordered delegation chains;
- invalid signatures;
- expired credentials;
- revoked delegations;
- unauthorized root issuers;
- usage-constraint relaxation;
- contextual-constraint violations;
- terminal-requester binding;
- relying-domain policy denial;
- capability issuance and verification;
- capability scope confinement;
- capability expiration;
- capability replay rejection through nonce consumption;
- cascading invalidation of multiple derived capabilities;
- REST authorization;
- OPA policy decisions.

Live OPA integration tests are skipped unless explicitly enabled, as described below.

## Three-Hop Demonstration

Run:

```bash
python examples/demo.py
```

The demonstration constructs and validates a three-hop CoD, derives the effective scope, issues a capability, verifies it, and demonstrates capability invalidation following upstream delegation revocation.

## Open Policy Agent

Start OPA:

```bash
docker compose up -d
```

Check health:

```bash
curl http://localhost:8181/health
```

The CoDA policy decision endpoint is:

```text
http://localhost:8181/v1/data/coda/authz/decision
```

Run the live OPA integration tests:

```bash
RUN_OPA_INTEGRATION=1 \
python -m pytest tests/test_opa_integration.py -v
```

## Final-Revision Evaluation Prototype

The separate `evaluation-prototype/` directory contains the deployment and
benchmark artifacts used for the final manuscript revision. For a local
deployment, run:

```bash
cd evaluation-prototype
docker compose up -d --build
python3 benchmark_compare.py
```

The comparative benchmark covers CoDA and the controlled flat, UCAN-style,
and ZCAP-LD-style baselines. Additional drivers evaluate delegation depth,
security behavior, revocation, and distributed execution.

For the evaluated Plant, Vendor, Security, and Gateway VM deployment, follow
`evaluation-prototype/README.md` and
`evaluation-prototype/deployment/multivm/GATEWAY.md`. Runtime keys, generated
payloads, local environment files, and machine-specific addresses are
intentionally excluded from version control.

## Performance Experiments

All benchmark results generated by the scripts below are **fresh measurements of this reconstructed reference implementation**. They should not be interpreted as reproductions of the historical latency values reported in the manuscript.

### Online Authorization and Ledger-Inclusive Realization

Run:

```bash
python experiments/authorization_latency.py \
  --runs 100 \
  --warmup 10 \
  --depths 1 2 3 \
  --policy opa \
  --output results/authorization_latency_opa.csv
```

The benchmark distinguishes three quantities:

```text
online
    = authorization through capability issuance

ledger_anchoring
    = post-authorization commitment operation only

ledger_inclusive
    = online + ledger_anchoring
```

This distinction prevents online authorization latency from being conflated with ledger-inclusive execution time.

### Isolated CoDA Processing

To examine CoDA computational scaling without HTTP/OPA process overhead:

```bash
python experiments/authorization_latency.py \
  --runs 100 \
  --warmup 10 \
  --depths 1 2 3 \
  --policy local \
  --output results/authorization_latency_local.csv
```

### Phase Breakdown

For a three-hop CoD:

```bash
python experiments/phase_breakdown.py \
  --depth 3 \
  --runs 100 \
  --warmup 10 \
  --policy opa
```

This separately measures:

```text
CoD validation
Policy evaluation
Capability issuance
Ledger anchoring
```

### Same-Stack Authorization Baseline

This benchmark isolates the incremental cost of validating delegated authority within the reconstructed reference implementation. It compares:

- local policy evaluation only;
- validation of the terminal signed delegation credential plus local policy;
- validation of the complete CoD plus local policy.

Capability issuance and ledger anchoring are excluded so that the benchmark focuses on authorization-processing overhead.

Run:

```bash
python experiments/same_stack_baseline.py \
  --runs 100 \
  --warmup 10 \
  --output results/same_stack_baseline.csv
```

The generated values are fresh measurements of the reconstructed reference implementation and are not intended to reproduce the historical same-stack latency values reported in the manuscript.

### Cascading Revocation Scalability

This benchmark measures the total time required to verify and reject multiple capabilities after an upstream delegation on which they depend has been revoked.

Run:

```bash
python experiments/revocation_scalability.py \
  --runs 100 \
  --warmup 10 \
  --sizes 1 10 50 100 500 1000 \
  --output results/revocation_scalability.csv
```

For each capability count, the benchmark records:

- total cascading rejection-check latency;
- revocation-registration latency;
- mean, standard deviation, minimum, maximum, and 95% confidence interval;
- number of rejected capabilities;
- authorization leakage.

A valid run must report zero authorization leakage for every tested capability count.

### Capability Replay Ablation

CoDA capabilities use nonce consumption to reject reuse of an already accepted capability. This experiment compares normal capability verification with an ablation variant in which nonce consumption is deliberately disabled.

Run:

```bash
python experiments/replay_ablation.py \
  --output results/replay_ablation.csv
```

Expected behavior:

```text
normal_nonce_consumption:
    first use accepted
    second use rejected

nonce_consumption_disabled:
    first use accepted
    second use accepted
```

The nonce-disabled variant exists **only as a security ablation**. It deliberately weakens replay protection and must not be used as a production configuration.

### Concurrent Authorization and Resource Utilization

This benchmark evaluates the three-hop online authorization path under
simultaneous request loads. It uses OPA policy evaluation with persistent
pooled HTTP connections and excludes ledger anchoring from the measured
authorization path.

Install the benchmark dependency:

```bash
python -m pip install -e ".[test,benchmark]"
```

With OPA running through the root `docker-compose.yml`, run:

```bash
python experiments/concurrent_authorization.py \
  --levels 1 5 10 25 50 100 \
  --trials 5 \
  --output results/concurrent_authorization.csv \
  --trials-output results/concurrent_authorization_trials.csv
```

## Ledger Note

`MemoryCommitmentLedger` implements the cryptographic commitment semantics needed by the reconstructed reference implementation.

It is **not an IOTA implementation** and does not submit transactions to an external distributed ledger.

Consequently, latency measured for `MemoryCommitmentLedger` must not be interpreted as distributed-ledger confirmation, finality, or IOTA anchoring latency.

The ledger interface is intentionally separated so that a production ledger or DLT adapter can replace the in-memory implementation without changing the core CoDA authorization logic.

## Interpreting Benchmark Results

OPA-backed measurements include HTTP communication and OPA/Rego policy-evaluation overhead. These components can dominate the comparatively small per-hop CoD validation cost.

The local-policy benchmarks are useful for isolating delegation-validation overhead, while OPA-backed experiments represent a more complete deployed authorization path.

Absolute results depend on hardware, operating system, Python version, container runtime, OPA version, system load, and benchmark configuration.

Results generated by this repository should therefore be interpreted as measurements of the reconstructed reference implementation rather than as direct reproductions of the manuscript's historical evaluation measurements.

## Security Boundary

The REST authorization interface accepts signed delegation credentials and authorization requests.

It deliberately does **not** expose endpoints allowing remote clients to:

```text
register trusted DID keys
add trusted root issuers
modify relying-domain policy
```

Trust configuration therefore remains outside the untrusted authorization request path.

The reference implementation assumes that relying-domain signing keys, trust configuration, policy configuration, and the host environment are protected from unauthorized modification.

## License

No software license has yet been assigned to this research artifact.

## Citation

Citation metadata is provided through `CITATION.cff`.
