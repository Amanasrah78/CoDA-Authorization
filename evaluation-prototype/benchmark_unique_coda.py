import csv
import json
import math
import os
import statistics
import time
import urllib.request
from collections import defaultdict
from pathlib import Path

PLANT = os.getenv("PLANT_URL", "http://10.10.10.10:8001")
CODA = os.getenv("CODA_URL", "http://127.0.0.1:8000")
UCAN = os.getenv("UCAN_URL", "http://127.0.0.1:8200")
ZCAP = os.getenv("ZCAP_URL", "http://127.0.0.1:8300")

RESOURCE = "vendorB/diagnostics/compressor_7"
ACTION = "diagnose"
VENDOR_AGENT = "did:vendorB:VendorAgent"

BUDGETS = [1, 2, 3, 4]
TRIALS = int(os.getenv("TRIALS", "10"))

OUTDIR = Path("evaluation/results/unique_coda")
OUTDIR.mkdir(parents=True, exist_ok=True)


def post(base, path, payload, timeout=10):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def timed_post(base, path, payload):
    start = time.perf_counter_ns()
    result = post(base, path, payload)
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    return result, elapsed_ms


def next_delegate(t, h):
    if t == h:
        return VENDOR_AGENT
    return f"did:test:Agent{t + 2}"


# ----------------------------------------------------------
# CoDA
# h = number of downstream hops after the root credential.
# chain_length = h + 1
# ----------------------------------------------------------

def build_coda(k, h):
    root_target = (
        VENDOR_AGENT if h == 0
        else "did:test:Agent2"
    )

    root = post(
        PLANT,
        "/issue-delegation",
        {
            "delegatee_did": root_target,
            "max_depth": k,
            "ttl": 3600
        }
    )

    if not root.get("issued"):
        raise RuntimeError(f"CoDA root issuance failed: {root}")

    chain = [root]
    parent = root["delegation_credential"]

    for t in range(1, h + 1):
        delegatee = next_delegate(t, h)

        remaining = parent.get(
            "constraints", {}
        ).get("max_depth", 0)

        if remaining > 0:
            child = post(
                PLANT,
                "/issue-next-hop-delegation",
                {
                    "parent_delegation_credential": parent,
                    "delegatee_did": delegatee,
                    "ttl": 3600
                }
            )
        else:
            # Experiment-only adversarial path.
            # Credential remains correctly signed and linked,
            # but normal CoDA depth issuance is deliberately bypassed.
            child = post(
                PLANT,
                "/issue-test-overdepth-delegation",
                {
                    "parent_delegation_credential": parent,
                    "delegatee_did": delegatee,
                    "forced_max_depth": 0,
                    "ttl": 3600
                }
            )

        if not child.get("issued"):
            raise RuntimeError(
                f"CoDA child issuance failed "
                f"(k={k}, h={h}, t={t}): {child}"
            )

        chain.append(child)
        parent = child["delegation_credential"]

    return chain


def validate_coda(chain):
    return timed_post(
        CODA,
        "/validate-cod",
        {"chain_of_delegation": chain}
    )


# ----------------------------------------------------------
# UCAN-style
# No CoDA-like depth-budget field is added.
# ----------------------------------------------------------

def build_ucan(h):
    root_target = (
        VENDOR_AGENT if h == 0
        else "did:test:Agent2"
    )

    root_result = post(
        UCAN,
        "/issue-root",
        {
            "aud": root_target,
            "ttl": 3600,
            "cap": {
                "resources": [
                    "vendorB/diagnostics/*"
                ],
                "actions": [ACTION]
            }
        }
    )

    root = root_result["ucan"]
    chain = [root]
    parent = root

    for t in range(1, h + 1):
        delegatee = next_delegate(t, h)

        result = post(
            UCAN,
            "/issue-next-hop",
            {
                "parent_ucan": parent,
                "aud": delegatee,
                "ttl": 3600
            }
        )

        if not result.get("issued"):
            raise RuntimeError(
                f"UCAN child issuance failed "
                f"(h={h}, t={t}): {result}"
            )

        parent = result["ucan"]
        chain.append(parent)

    return chain


def validate_ucan(chain):
    return timed_post(
        UCAN,
        "/validate-chain",
        {
            "ucan_chain": chain,
            "resource": RESOURCE,
            "action": ACTION
        }
    )


# ----------------------------------------------------------
# ZCAP-LD-style
# No CoDA-like depth-budget field is added.
# ----------------------------------------------------------

def build_zcap(h):
    root_target = (
        VENDOR_AGENT if h == 0
        else "did:test:Agent2"
    )

    root_result = post(
        ZCAP,
        "/issue-root",
        {
            "invoker": root_target,
            "ttl": 3600,
            "allowedAction": [ACTION],
            "allowedResource": [
                "vendorB/diagnostics/*"
            ]
        }
    )

    root = root_result["zcap"]
    chain = [root]
    parent = root

    for t in range(1, h + 1):
        delegatee = next_delegate(t, h)

        result = post(
            ZCAP,
            "/issue-next-hop",
            {
                "parent_zcap": parent,
                "invoker": delegatee,
                "ttl": 3600
            }
        )

        if not result.get("issued"):
            raise RuntimeError(
                f"ZCAP child issuance failed "
                f"(h={h}, t={t}): {result}"
            )

        parent = result["zcap"]
        chain.append(parent)

    return chain


def validate_zcap(chain):
    return timed_post(
        ZCAP,
        "/validate-chain",
        {
            "zcap_chain": chain,
            "resource": RESOURCE,
            "action": ACTION
        }
    )


def percentile(values, p):
    if not values:
        return None
    s = sorted(values)
    rank = max(
        1,
        math.ceil((p / 100.0) * len(s))
    )
    return s[rank - 1]


def record(
    rows,
    mechanism,
    k,
    h,
    trial,
    result,
    latency_ms
):
    rows.append({
        "mechanism": mechanism,
        "benchmark_budget_k": k,
        "downstream_hops_h": h,
        "chain_length": h + 1,
        "over_depth": h > k,
        "trial": trial,
        "valid": bool(result.get("valid", False)),
        "reason": result.get("reason"),
        "validation_latency_ms": latency_ms
    })


def summarize(rows):
    groups = defaultdict(list)

    for row in rows:
        key = (
            row["mechanism"],
            row["benchmark_budget_k"],
            row["downstream_hops_h"]
        )
        groups[key].append(row)

    summary = []

    for key in sorted(groups):
        mechanism, k, h = key
        group = groups[key]

        latencies = [
            x["validation_latency_ms"]
            for x in group
        ]

        accepted = sum(
            1 for x in group if x["valid"]
        )

        reasons = sorted({
            x["reason"]
            for x in group
            if x["reason"]
        })

        summary.append({
            "mechanism": mechanism,
            "benchmark_budget_k": k,
            "downstream_hops_h": h,
            "chain_length": h + 1,
            "over_depth": h > k,
            "trials": len(group),
            "accepted": accepted,
            "rejected": len(group) - accepted,
            "acceptance_pct":
                100.0 * accepted / len(group),
            "latency_mean_ms":
                statistics.mean(latencies),
            "latency_median_ms":
                statistics.median(latencies),
            "latency_p95_ms":
                percentile(latencies, 95),
            "latency_p99_ms":
                percentile(latencies, 99),
            "reasons": " | ".join(reasons)
        })

    return summary


def main():
    rows = []

    print(
        f"unique_coda-A: {TRIALS} trials/condition"
    )

    for k in BUDGETS:
        # Test valid region plus three over-depth levels.
        for h in range(0, k + 4):

            print(
                f"\nk={k}, h={h}, "
                f"over_depth={h > k}"
            )

            for trial in range(1, TRIALS + 1):

                coda_chain = build_coda(k, h)
                result, latency = validate_coda(
                    coda_chain
                )
                record(
                    rows, "CoDA",
                    k, h, trial,
                    result, latency
                )

                ucan_chain = build_ucan(h)
                result, latency = validate_ucan(
                    ucan_chain
                )
                record(
                    rows, "UCAN-style",
                    k, h, trial,
                    result, latency
                )

                zcap_chain = build_zcap(h)
                result, latency = validate_zcap(
                    zcap_chain
                )
                record(
                    rows, "ZCAP-LD-style",
                    k, h, trial,
                    result, latency
                )

            current = [
                r for r in rows
                if r["benchmark_budget_k"] == k
                and r["downstream_hops_h"] == h
            ]

            for mechanism in (
                "CoDA",
                "UCAN-style",
                "ZCAP-LD-style"
            ):
                subset = [
                    r for r in current
                    if r["mechanism"] == mechanism
                ]
                accepted = sum(
                    r["valid"] for r in subset
                )
                print(
                    f"  {mechanism:14s}: "
                    f"{accepted}/{len(subset)} accepted"
                )

    summary = summarize(rows)

    raw_csv = OUTDIR / "unique_coda_raw.csv"
    summary_csv = OUTDIR / "unique_coda_summary.csv"
    json_path = OUTDIR / "unique_coda_results.json"

    with raw_csv.open("w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=rows[0].keys()
        )
        writer.writeheader()
        writer.writerows(rows)

    with summary_csv.open("w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=summary[0].keys()
        )
        writer.writeheader()
        writer.writerows(summary)

    json_path.write_text(
        json.dumps(
            {
                "experiment": "unique_coda-A",
                "definition": {
                    "k":
                        "configured CoDA max_depth",
                    "h":
                        "downstream hops after root",
                    "over_depth":
                        "h > k"
                },
                "trials_per_condition": TRIALS,
                "budgets": BUDGETS,
                "raw": rows,
                "summary": summary
            },
            indent=2
        )
    )

    print("\n====================================")
    print("OVER-DEPTH RESULTS")
    print("====================================")

    for k in BUDGETS:
        print(f"\nBudget k={k}")

        for mechanism in (
            "CoDA",
            "UCAN-style",
            "ZCAP-LD-style"
        ):
            over = [
                r for r in rows
                if r["mechanism"] == mechanism
                and r["benchmark_budget_k"] == k
                and r["over_depth"]
            ]

            accepted = sum(
                r["valid"] for r in over
            )

            pct = (
                100.0 * accepted / len(over)
                if over else 0.0
            )

            print(
                f"  {mechanism:14s}: "
                f"{accepted}/{len(over)} "
                f"over-depth accepted "
                f"({pct:.1f}%)"
            )

    print("\nSaved:")
    print(raw_csv)
    print(summary_csv)
    print(json_path)


if __name__ == "__main__":
    main()
