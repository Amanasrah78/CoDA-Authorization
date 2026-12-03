import csv
import json
import os
import statistics
import time
import urllib.request
from pathlib import Path

PLANT = os.getenv("PLANT_URL", "http://10.10.10.10:8001")
CODA = os.getenv("CODA_URL", "http://127.0.0.1:8000")
UCAN = os.getenv("UCAN_URL", "http://127.0.0.1:8200")
ZCAP = os.getenv("ZCAP_URL", "http://127.0.0.1:8300")
LEDGER = os.getenv("LEDGER_URL", "http://10.10.30.10:9000")

RESOURCE = "vendorB/diagnostics/compressor_7"
ACTION = "diagnose"
SUBJECT = "did:vendorB:VendorAgent"

CONTEXT = {
    "asset": "compressor_7",
    "state": "maintenance",
    "temperature": 78,
    "productionMode": "normal"
}

N_VALUES = [
    int(x)
    for x in os.getenv("N_VALUES", "1,10").split(",")
]

RUNS = int(os.getenv("RUNS", "1"))

OUTDIR = Path("evaluation/results/unique_coda")
OUTDIR.mkdir(parents=True, exist_ok=True)


def post(base, path, payload=None, timeout=15):
    if payload is None:
        payload = {}

    last_error = None

    for attempt in range(1, 4):
        try:
            req = urllib.request.Request(
                base + path,
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"},
                method="POST"
            )

            with urllib.request.urlopen(
                req,
                timeout=timeout
            ) as r:
                return json.loads(r.read())

        except Exception as exc:
            last_error = exc

            if attempt < 3:
                time.sleep(0.5 * attempt)

    raise RuntimeError(
        f"POST failed after 3 attempts: "
        f"{base}{path}: {last_error}"
    )


def timed_post(base, path, payload):
    start = time.perf_counter_ns()
    result = post(base, path, payload)
    ms = (time.perf_counter_ns() - start) / 1_000_000
    return result, ms


def reset_ledger():
    result = post(
        LEDGER,
        "/reset-test-only",
        {}
    )

    if not result.get("reset"):
        raise RuntimeError(
            f"Ledger reset failed: {result}"
        )


def issue_with_policy_retry(base, path, payload, label):
    """
    Retry only transient relying-domain policy connectivity failures.
    The failure occurs before capability realization/ledger anchoring,
    so retrying does not duplicate an issued capability.
    """
    last_result = None

    for attempt in range(1, 6):
        result = post(
            base,
            path,
            payload,
            timeout=20
        )

        if result.get("issued"):
            return result

        last_result = result

        reason = result.get("reason", "")
        details = result.get("details", "")

        transient_failure = (
            reason == "Relying-domain policy evaluation failed"
            or (
                reason == "Accountability anchoring failed"
                and "ConnectTimeoutError" in details
            )
        )

        if transient_failure:
            print(
                f"    {label}: transient infrastructure failure "
                f"({reason}), retry {attempt}/5"
            )
            time.sleep(attempt)
            continue

        return result

    return last_result


# ============================================================
# CoDA
# ============================================================

def build_coda_chain():
    root = post(
        PLANT,
        "/issue-delegation",
        {
            "delegatee_did": "did:test:Agent2",
            "max_depth": 1,
            "ttl": 3600
        }
    )

    child = post(
        PLANT,
        "/issue-next-hop-delegation",
        {
            "parent_delegation_credential":
                root["delegation_credential"],
            "delegatee_did": SUBJECT,
            "ttl": 3600
        }
    )

    return root, [root, child]


def issue_coda(chain):
    result = issue_with_policy_retry(
        CODA,
        "/issue-capability-from-cod",
        {
            "chain_of_delegation": chain,
            "subject": SUBJECT,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },
        "CoDA"
    )

    if not result.get("issued"):
        raise RuntimeError(
            f"CoDA issuance failed: {result}"
        )

    return result


def verify_coda(signed):
    return post(
        CODA,
        "/verify-capability",
        {"signed_capability": signed}
    )


# ============================================================
# UCAN-style
# ============================================================

def build_ucan_chain():
    root = post(
        UCAN,
        "/issue-root",
        {
            "aud": "did:test:Agent2",
            "ttl": 3600,
            "cap": {
                "resources": [
                    "vendorB/diagnostics/*"
                ],
                "actions": [ACTION]
            }
        }
    )["ucan"]

    child = post(
        UCAN,
        "/issue-next-hop",
        {
            "parent_ucan": root,
            "aud": SUBJECT,
            "ttl": 3600
        }
    )["ucan"]

    return root, [root, child]


def issue_ucan(chain):
    result = issue_with_policy_retry(
        UCAN,
        "/authorize-ucan",
        {
            "ucan_chain": chain,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },
        "UCAN"
    )

    if not result.get("issued"):
        raise RuntimeError(
            f"UCAN issuance failed: {result}"
        )

    return result


def verify_ucan(signed):
    return post(
        UCAN,
        "/verify-capability",
        {"signed_capability": signed}
    )


# ============================================================
# ZCAP-LD-style
# ============================================================

def build_zcap_chain():
    root = post(
        ZCAP,
        "/issue-root",
        {
            "invoker": "did:test:Agent2",
            "ttl": 3600,
            "allowedAction": [ACTION],
            "allowedResource": [
                "vendorB/diagnostics/*"
            ]
        }
    )["zcap"]

    child = post(
        ZCAP,
        "/issue-next-hop",
        {
            "parent_zcap": root,
            "invoker": SUBJECT,
            "ttl": 3600
        }
    )["zcap"]

    return root, [root, child]


def issue_zcap(chain):
    result = issue_with_policy_retry(
        ZCAP,
        "/authorize-zcap",
        {
            "zcap_chain": chain,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },
        "ZCAP-LD"
    )

    if not result.get("issued"):
        raise RuntimeError(
            f"ZCAP issuance failed: {result}"
        )

    return result


def verify_zcap(signed):
    return post(
        ZCAP,
        "/verify-capability",
        {"signed_capability": signed}
    )


# ============================================================
# Experiment
# ============================================================

def run_one(mechanism, n, run_id):
    reset_ledger()

    if mechanism == "CoDA":
        root, chain = build_coda_chain()
        issue = issue_coda
        verify = verify_coda

    elif mechanism == "UCAN-style+overlay":
        root, chain = build_ucan_chain()
        issue = issue_ucan
        verify = verify_ucan

    elif mechanism == "ZCAP-LD-style+overlay":
        root, chain = build_zcap_chain()
        issue = issue_zcap
        verify = verify_zcap

    else:
        raise ValueError(mechanism)

    signed_caps = []
    chain_hashes = []

    for _ in range(n):
        result = issue(chain)

        signed_caps.append(
            result["signed_capability"]
        )

        capability = result["capability"]

        if mechanism == "CoDA":
            chain_hashes.append(
                capability["cod_hash"]
            )
        elif mechanism == "UCAN-style+overlay":
            chain_hashes.append(
                capability["ucan_chain_hash"]
            )
        else:
            chain_hashes.append(
                capability["zcap_chain_hash"]
            )

    if len(set(chain_hashes)) != 1:
        raise RuntimeError(
            f"{mechanism}: inconsistent chain hashes"
        )

    pre_results = [
        verify(cap)
        for cap in signed_caps
    ]

    pre_valid = sum(
        1
        for r in pre_results
        if r.get("valid")
    )

    if mechanism == "CoDA":
        revoke_result, revoke_ms = timed_post(
            CODA,
            "/revoke-delegation",
            {
                "delegation_id":
                    root["delegation_credential"][
                        "delegation_id"
                    ],
                "cod_hash": chain_hashes[0],
                "reason":
                    "unique_coda-B2 benchmark"
            }
        )

        invalidated_records = (
            revoke_result
            .get("capability_invalidation", {})
            .get("revoked_count", 0)
        )

    elif mechanism == "UCAN-style+overlay":
        revoke_result, revoke_ms = timed_post(
            UCAN,
            "/revoke-with-propagation-test-only",
            {
                "cid": root["cid"],
                "ucan_chain": chain,
                "reason":
                    "unique_coda-B2 parity-overlay benchmark"
            }
        )

        if not revoke_result.get("propagated", False):
            raise RuntimeError(
                f"UCAN propagation failed: {revoke_result}"
            )

        invalidated_records = (
            revoke_result
            .get("capability_invalidation", {})
            .get("revoked_count", 0)
        )

    elif mechanism == "ZCAP-LD-style+overlay":
        revoke_result, revoke_ms = timed_post(
            ZCAP,
            "/revoke-with-propagation-test-only",
            {
                "capability_id":
                    root["capability_id"],
                "zcap_chain": chain,
                "reason":
                    "unique_coda-B2 parity-overlay benchmark"
            }
        )

        if not revoke_result.get("propagated", False):
            raise RuntimeError(
                f"ZCAP propagation failed: {revoke_result}"
            )

        invalidated_records = (
            revoke_result
            .get("capability_invalidation", {})
            .get("revoked_count", 0)
        )

    else:
        raise ValueError(mechanism)

    post_results = [
        verify(cap)
        for cap in signed_caps
    ]

    post_valid = sum(
        1
        for r in post_results
        if r.get("valid")
    )

    leakage_rate = (
        post_valid / n
        if n else 0.0
    )

    row = {
        "mechanism": mechanism,
        "N": n,
        "run": run_id,
        "pre_valid": pre_valid,
        "pre_valid_pct":
            100.0 * pre_valid / n,
        "revocation_latency_ms":
            revoke_ms,
        "invalidated_records":
            invalidated_records,
        "post_valid":
            post_valid,
        "post_invalid":
            n - post_valid,
        "post_revocation_leakage":
            leakage_rate,
        "post_revocation_leakage_pct":
            100.0 * leakage_rate
    }

    print(
        f"  {mechanism:14s} "
        f"pre={pre_valid}/{n} "
        f"invalidated={invalidated_records} "
        f"post-valid={post_valid}/{n} "
        f"leakage={100*leakage_rate:.1f}% "
        f"revoke={revoke_ms:.3f} ms"
    )

    return row


def main():
    rows = []

    print(
        f"unique_coda-B2: "
        f"N={N_VALUES}, RUNS={RUNS}"
    )

    for n in N_VALUES:
        for run_id in range(1, RUNS + 1):

            print(
                f"\nN={n}, run={run_id}"
            )

            for mechanism in (
                "CoDA",
                "UCAN-style+overlay",
                "ZCAP-LD-style+overlay"
            ):
                rows.append(
                    run_one(
                        mechanism,
                        n,
                        run_id
                    )
                )

    raw_path = (
        OUTDIR /
        "unique_coda_revocation_b2_raw.csv"
    )

    with raw_path.open(
        "w",
        newline=""
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=rows[0].keys()
        )
        writer.writeheader()
        writer.writerows(rows)

    summary = []

    for mechanism in (
        "CoDA",
        "UCAN-style+overlay",
        "ZCAP-LD-style+overlay"
    ):
        for n in N_VALUES:

            group = [
                r for r in rows
                if r["mechanism"] == mechanism
                and r["N"] == n
            ]

            revocation = [
                r["revocation_latency_ms"]
                for r in group
            ]

            summary.append({
                "mechanism": mechanism,
                "N": n,
                "runs": len(group),
                "revocation_median_ms":
                    statistics.median(
                        revocation
                    ),
                "revocation_mean_ms":
                    statistics.mean(
                        revocation
                    ),
                "mean_invalidated_records":
                    statistics.mean(
                        r["invalidated_records"]
                        for r in group
                    ),
                "mean_post_valid":
                    statistics.mean(
                        r["post_valid"]
                        for r in group
                    ),
                "mean_leakage_pct":
                    statistics.mean(
                        r[
                            "post_revocation_leakage_pct"
                        ]
                        for r in group
                    )
            })

    summary_path = (
        OUTDIR /
        "unique_coda_revocation_b2_summary.csv"
    )

    with summary_path.open(
        "w",
        newline=""
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=summary[0].keys()
        )
        writer.writeheader()
        writer.writerows(summary)

    print("\n====================================")
    print("POST-REVOCATION SUMMARY")
    print("====================================")

    for row in summary:
        print(
            f"{row['mechanism']:14s} "
            f"N={row['N']:4d} "
            f"invalidated="
            f"{row['mean_invalidated_records']:.1f} "
            f"leakage="
            f"{row['mean_leakage_pct']:.1f}% "
            f"revoke-med="
            f"{row['revocation_median_ms']:.3f} ms"
        )

    print("\nSaved:")
    print(raw_path)
    print(summary_path)


if __name__ == "__main__":
    main()
