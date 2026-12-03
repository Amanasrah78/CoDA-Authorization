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


def post(base, path, payload=None, timeout=8, attempts=2):
    if payload is None:
        payload = {}

    last_error = None

    for attempt in range(1, attempts + 1):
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

            if attempt < attempts:
                time.sleep(0.5 * attempt)

    raise RuntimeError(
        f"POST failed after {attempts} attempt(s): "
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

    for attempt in range(1, 3):
        result = post(
            base,
            path,
            payload,
            timeout=12,
            attempts=1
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
                f"({reason}), retry {attempt}/2"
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

    elif mechanism == "UCAN-style":
        root, chain = build_ucan_chain()
        issue = issue_ucan
        verify = verify_ucan

    elif mechanism == "ZCAP-LD-style":
        root, chain = build_zcap_chain()
        issue = issue_zcap
        verify = verify_zcap

    else:
        raise ValueError(mechanism)

    signed_caps = []
    chain_hashes = []
    capability_expiries = []

    for _ in range(n):
        result = issue(chain)

        signed_caps.append(
            result["signed_capability"]
        )

        capability = result["capability"]

        capability_expiries.append(
            capability["exp"]
        )

        if mechanism == "CoDA":
            chain_hashes.append(
                capability["cod_hash"]
            )
        elif mechanism == "UCAN-style":
            chain_hashes.append(
                capability["ucan_chain_hash"]
            )
        else:
            chain_hashes.append(
                capability["zcap_chain_hash"]
            )

        # Pace setup traffic only. This delay is outside the
        # measured revocation interval.
        time.sleep(0.005)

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

    if pre_valid != n:
        raise RuntimeError(
            f"{mechanism}: pre-revocation validity "
            f"is {pre_valid}/{n}; condition discarded"
        )

    min_exp = min(capability_expiries)

    if time.time() >= min_exp - 30:
        raise RuntimeError(
            f"{mechanism}: capability lifetime too close "
            f"to expiration before revocation; "
            f"condition discarded"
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
                    "unique_coda-B benchmark"
            }
        )

        invalidated_records = (
            revoke_result
            .get("capability_invalidation", {})
            .get("revoked_count", 0)
        )

    elif mechanism == "UCAN-style":
        revoke_result, revoke_ms = timed_post(
            UCAN,
            "/revoke",
            {"cid": root["cid"]}
        )

        invalidated_records = 0

    else:
        revoke_result, revoke_ms = timed_post(
            ZCAP,
            "/revoke",
            {
                "capability_id":
                    root["capability_id"]
            }
        )

        invalidated_records = 0

    post_results = [
        verify(cap)
        for cap in signed_caps
    ]

    post_valid = sum(
        1
        for r in post_results
        if r.get("valid")
    )

    if time.time() >= min_exp:
        raise RuntimeError(
            f"{mechanism}: capability expired during "
            f"post-revocation verification; "
            f"condition discarded"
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
        f"unique_coda-B: "
        f"N={N_VALUES}, RUNS={RUNS}"
    )

    for n in N_VALUES:
        for run_id in range(1, RUNS + 1):

            print(
                f"\nN={n}, run={run_id}"
            )

            for mechanism in (
                "CoDA",
                "UCAN-style",
                "ZCAP-LD-style"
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
        "unique_coda_revocation_raw.csv"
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
        "UCAN-style",
        "ZCAP-LD-style"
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
        "unique_coda_revocation_summary.csv"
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
