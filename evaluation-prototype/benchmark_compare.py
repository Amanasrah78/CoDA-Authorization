import csv
import json
import math
import statistics
import time
import urllib.request
from pathlib import Path


WARMUP = 50
ITERATIONS = 1000

CONTEXT = {
    "asset": "compressor_7",
    "state": "maintenance",
    "temperature": 78,
    "productionMode": "normal"
}

RESOURCE = "vendorB/diagnostics/compressor_7"
ACTION = "diagnose"


def post(url, payload):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    start = time.perf_counter()
    result = json.loads(urllib.request.urlopen(req).read())
    elapsed_ms = (time.perf_counter() - start) * 1000

    return result, elapsed_ms


def summarize(values):
    values = sorted(values)

    def percentile(p):
        k = (len(values) - 1) * p
        f = math.floor(k)
        c = math.ceil(k)

        if f == c:
            return values[int(k)]

        return values[f] * (c - k) + values[c] * (k - f)

    return {
        "n": len(values),
        "mean_ms": round(statistics.mean(values), 4),
        "median_ms": round(statistics.median(values), 4),
        "std_ms": round(
            statistics.stdev(values) if len(values) > 1 else 0.0, 4
        ),
        "p95_ms": round(percentile(0.95), 4),
        "p99_ms": round(percentile(0.99), 4),
        "min_ms": round(min(values), 4),
        "max_ms": round(max(values), 4)
    }


def make_flat():
    r, _ = post(
        "http://localhost:8100/issue-flat-credential",
        {
            "subject": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "scope": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": ["diagnose"]
            }
        }
    )
    return r


def make_ucan():
    root, _ = post(
        "http://localhost:8200/issue-root",
        {
            "aud": "did:factoryA:TwinAgent",
            "ttl": 3600,
            "cap": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": ["diagnose"]
            }
        }
    )

    child, _ = post(
        "http://localhost:8200/issue-child",
        {
            "parent_ucan": root["ucan"],
            "aud": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "cap": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": ["diagnose"]
            }
        }
    )

    return [root["ucan"], child["ucan"]]


def make_zcap():
    root, _ = post(
        "http://localhost:8300/issue-root",
        {
            "invoker": "did:factoryA:TwinAgent",
            "ttl": 3600,
            "allowedAction": ["diagnose"],
            "allowedResource": ["vendorB/diagnostics/*"]
        }
    )

    child, _ = post(
        "http://localhost:8300/issue-child",
        {
            "parent_zcap": root["zcap"],
            "invoker": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "allowedAction": ["diagnose"],
            "allowedResource": ["vendorB/diagnostics/*"]
        }
    )

    return [root["zcap"], child["zcap"]]


def make_coda():
    root, _ = post(
        "http://localhost:8001/issue-delegation",
        {
            "max_depth": 1,
            "ttl": 3600,
            "delegatee_did": "did:factoryA:TwinAgent",
            "scope": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": ["diagnose"]
            },
            "context": "maintenance"
        }
    )

    child, _ = post(
        "http://localhost:8001/issue-second-hop-delegation",
        {
            "parent_delegation_credential":
                root["delegation_credential"],
            "delegatee_did": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "scope": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": ["diagnose"]
            },
            "context": "maintenance"
        }
    )

    return [root, child]


def run(mechanism, url, payload_builder, internal_extractor):
    rows = []

    for i in range(WARMUP + ITERATIONS):
        result, external_ms = post(url, payload_builder())

        if not result.get("issued"):
            raise RuntimeError(
                f"{mechanism} failed: {json.dumps(result, indent=2)}"
            )

        if i >= WARMUP:
            rows.append({
                "mechanism": mechanism,
                "iteration": i - WARMUP + 1,
                "internal_online_ms":
                    round(internal_extractor(result), 4),
                "external_http_ms":
                    round(external_ms, 4)
            })

    return rows


def main():
    print("Preparing authorization artifacts...")

    flat = make_flat()
    ucan = make_ucan()
    zcap = make_zcap()
    coda = make_coda()

    print("Running Flat...")
    flat_rows = run(
        "flat",
        "http://localhost:8100/authorize-flat",
        lambda: {
            "flat_credential": flat,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },
        lambda r: r["timing_ms"]["total_online_authorization"]
    )

    print("Running UCAN-style...")
    ucan_rows = run(
        "ucan",
        "http://localhost:8200/authorize-ucan",
        lambda: {
            "ucan_chain": ucan,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },
        lambda r: r["timing_ms"]["total_online_authorization"]
    )

    print("Running ZCAP-LD-style...")
    zcap_rows = run(
        "zcap",
        "http://localhost:8300/authorize-zcap",
        lambda: {
            "zcap_chain": zcap,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },
        lambda r: r["timing_ms"]["total_online_authorization"]
    )

    print("Running CoDA...")
    coda_rows = run(
        "coda",
        "http://localhost:8000/issue-capability-from-cod",
        lambda: {
            "chain_of_delegation": coda,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },
        lambda r: (
            r["timing_ms"]["cod_validation"]
            + r["timing_ms"]["context_evaluation"]
            + r["timing_ms"]["capability_realization"]
        )
    )

    rows = flat_rows + ucan_rows + zcap_rows + coda_rows

    output = Path(
        "results/comparative_flat_ucan_zcap_coda_1000.csv"
    )
    output.parent.mkdir(exist_ok=True)

    with open(output, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "mechanism",
                "iteration",
                "internal_online_ms",
                "external_http_ms"
            ]
        )
        writer.writeheader()
        writer.writerows(rows)

    for mechanism in ["flat", "ucan", "zcap", "coda"]:
        selected = [
            r for r in rows
            if r["mechanism"] == mechanism
        ]

        internal = [
            r["internal_online_ms"]
            for r in selected
        ]

        external = [
            r["external_http_ms"]
            for r in selected
        ]

        print()
        print(mechanism.upper())

        print("Internal online authorization:")
        print(json.dumps(
            summarize(internal),
            indent=2
        ))

        print("External HTTP latency:")
        print(json.dumps(
            summarize(external),
            indent=2
        ))

    print()
    print("Results written to:", output)


if __name__ == "__main__":
    main()
