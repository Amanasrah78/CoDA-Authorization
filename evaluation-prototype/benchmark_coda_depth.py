import csv
import json
import math
import statistics
import time
import urllib.request
from pathlib import Path


FACTORY = "http://localhost:8001"
VENDOR = "http://localhost:8000"

DEPTHS = [1, 2, 4, 6, 8, 10]

WARMUP = 50
ITERATIONS = 1000

RESOURCE = "vendorB/diagnostics/compressor_7"
ACTION = "diagnose"

SCOPE = {
    "resources": ["vendorB/diagnostics/*"],
    "actions": ["diagnose"]
}

CONTEXT = {
    "asset": "compressor_7",
    "state": "maintenance",
    "temperature": 78,
    "productionMode": "normal"
}


def post(url, payload):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    start = time.perf_counter()

    result = json.loads(
        urllib.request.urlopen(req).read()
    )

    external_ms = (
        time.perf_counter() - start
    ) * 1000

    return result, external_ms


def percentile(values, p):
    values = sorted(values)

    k = (len(values) - 1) * p
    f = math.floor(k)
    c = math.ceil(k)

    if f == c:
        return values[int(k)]

    return (
        values[f] * (c - k)
        + values[c] * (k - f)
    )


def summarize(values):
    return {
        "n": len(values),
        "mean_ms": round(
            statistics.mean(values), 4
        ),
        "median_ms": round(
            statistics.median(values), 4
        ),
        "std_ms": round(
            statistics.stdev(values)
            if len(values) > 1
            else 0.0,
            4
        ),
        "p95_ms": round(
            percentile(values, 0.95), 4
        ),
        "p99_ms": round(
            percentile(values, 0.99), 4
        ),
        "min_ms": round(min(values), 4),
        "max_ms": round(max(values), 4)
    }


def delegatee_for_position(position, depth):
    if position == depth:
        return "did:vendorB:VendorAgent"

    if position == 1:
        return "did:factoryA:TwinAgent"

    return f"did:test:Agent{position}"


def make_chain(depth):
    root, _ = post(
        FACTORY + "/issue-delegation",
        {
            "max_depth": depth - 1,
            "ttl": 3600,
            "delegatee_did":
                delegatee_for_position(
                    1,
                    depth
                ),
            "scope": SCOPE,
            "context": "maintenance"
        }
    )

    if not root.get("issued"):
        raise RuntimeError(
            f"Root issuance failed: {root}"
        )

    chain = [root]

    parent = root[
        "delegation_credential"
    ]

    for position in range(2, depth + 1):
        child, _ = post(
            FACTORY
            + "/issue-next-hop-delegation",
            {
                "parent_delegation_credential":
                    parent,
                "delegatee_did":
                    delegatee_for_position(
                        position,
                        depth
                    ),
                "ttl": 3600,
                "scope": SCOPE,
                "context": "maintenance"
            }
        )

        if not child.get("issued"):
            raise RuntimeError(
                f"Depth {depth}, "
                f"position {position}: "
                f"{child}"
            )

        chain.append(child)

        parent = child[
            "delegation_credential"
        ]

    return chain


def run_depth(depth):
    chain = make_chain(depth)

    rows = []

    total_runs = WARMUP + ITERATIONS

    for index in range(total_runs):

        result, external_ms = post(
            VENDOR
            + "/issue-capability-from-cod",
            {
                "chain_of_delegation": chain,
                "max_depth": depth - 1,
                "resource": RESOURCE,
                "action": ACTION,
                "context": CONTEXT
            }
        )

        if not result.get("issued"):
            raise RuntimeError(
                f"Depth {depth} failed:\n"
                + json.dumps(
                    result,
                    indent=2
                )
            )

        if index < WARMUP:
            continue

        timing = result["timing_ms"]

        validation_ms = (
            timing["cod_validation"]
        )

        context_ms = (
            timing["context_evaluation"]
        )

        capability_ms = (
            timing["capability_realization"]
        )

        internal_ms = (
            validation_ms
            + context_ms
            + capability_ms
        )

        rows.append({
            "depth": depth,
            "iteration":
                index - WARMUP + 1,
            "cod_validation_ms":
                validation_ms,
            "context_evaluation_ms":
                context_ms,
            "capability_realization_ms":
                capability_ms,
            "internal_online_ms":
                round(internal_ms, 4),
            "external_http_ms":
                round(external_ms, 4)
        })

    return rows


def main():

    all_rows = []

    for depth in DEPTHS:
        print(
            f"Running CoDA depth {depth}..."
        )

        rows = run_depth(depth)
        all_rows.extend(rows)

        validation = [
            row["cod_validation_ms"]
            for row in rows
        ]

        internal = [
            row["internal_online_ms"]
            for row in rows
        ]

        print(
            "  Validation:",
            json.dumps(
                summarize(validation)
            )
        )

        print(
            "  Internal online:",
            json.dumps(
                summarize(internal)
            )
        )

    output = Path(
        "results/"
        "coda_depth_scaling_1000.csv"
    )

    output.parent.mkdir(
        exist_ok=True
    )

    with open(
        output,
        "w",
        newline=""
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=[
                "depth",
                "iteration",
                "cod_validation_ms",
                "context_evaluation_ms",
                "capability_realization_ms",
                "internal_online_ms",
                "external_http_ms"
            ]
        )

        writer.writeheader()
        writer.writerows(all_rows)

    print()
    print(
        "Results written to:",
        output
    )


if __name__ == "__main__":
    main()
