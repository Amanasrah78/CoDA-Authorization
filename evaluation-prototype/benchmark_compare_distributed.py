import json
import math
import os
import statistics
import time
import urllib.request

WARMUP = 10
ITERATIONS = 100

RESOURCE = "vendorB/diagnostics/compressor_7"
ACTION = "diagnose"

CONTEXT = {
    "asset": "compressor_7",
    "state": "maintenance",
    "temperature": 78,
    "productionMode": "normal"
}

PLANT = os.getenv("PLANT_URL", "http://10.10.10.10:8001")
CODA = os.getenv("CODA_URL", "http://127.0.0.1:8000")
UCAN = os.getenv("UCAN_URL", "http://127.0.0.1:8200")
ZCAP = os.getenv("ZCAP_URL", "http://127.0.0.1:8300")


def post(url, payload):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    start = time.perf_counter()

    result = json.loads(
        urllib.request.urlopen(req, timeout=10).read()
    )

    elapsed_ms = (time.perf_counter() - start) * 1000

    return result, elapsed_ms


def summarize(values):
    if not values:
        return {
            "n": 0,
            "mean_ms": None,
            "median_ms": None,
            "std_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "min_ms": None,
            "max_ms": None
        }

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
        "mean_ms": round(statistics.mean(values), 3),
        "median_ms": round(statistics.median(values), 3),
        "std_ms": round(
            statistics.stdev(values) if len(values) > 1 else 0.0,
            3
        ),
        "p95_ms": round(percentile(0.95), 3),
        "p99_ms": round(percentile(0.99), 3),
        "min_ms": round(min(values), 3),
        "max_ms": round(max(values), 3)
    }


def make_ucan():
    root, _ = post(
        f"{UCAN}/issue-root",
        {
            "aud": "did:factoryA:TwinAgent",
            "ttl": 3600,
            "cap": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": [ACTION]
            }
        }
    )

    child, _ = post(
        f"{UCAN}/issue-child",
        {
            "parent_ucan": root["ucan"],
            "aud": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "cap": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": [ACTION]
            }
        }
    )

    return [root["ucan"], child["ucan"]]


def make_zcap():
    root, _ = post(
        f"{ZCAP}/issue-root",
        {
            "invoker": "did:factoryA:TwinAgent",
            "ttl": 3600,
            "allowedAction": [ACTION],
            "allowedResource": ["vendorB/diagnostics/*"]
        }
    )

    child, _ = post(
        f"{ZCAP}/issue-child",
        {
            "parent_zcap": root["zcap"],
            "invoker": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "allowedAction": [ACTION],
            "allowedResource": ["vendorB/diagnostics/*"]
        }
    )

    return [root["zcap"], child["zcap"]]


def make_coda():
    root, _ = post(
        f"{PLANT}/issue-delegation",
        {
            "max_depth": 1,
            "ttl": 3600,
            "delegatee_did": "did:factoryA:TwinAgent",
            "scope": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": [ACTION]
            },
            "context": "maintenance"
        }
    )

    child, _ = post(
        f"{PLANT}/issue-second-hop-delegation",
        {
            "parent_delegation_credential":
                root["delegation_credential"],
            "delegatee_did": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "scope": {
                "resources": ["vendorB/diagnostics/*"],
                "actions": [ACTION]
            },
            "context": "maintenance"
        }
    )

    return [root, child]


def record_result(name, result, elapsed_ms, stores):
    if not result.get("issued"):
        stores[name]["failed"] += 1
        print(name, "FAILED:", result)
        return

    stores[name]["success"] += 1
    stores[name]["external"].append(elapsed_ms)

    timing = result["timing_ms"]

    if name == "coda":
        stores[name]["internal"].append(
            timing["total"]
        )
    else:
        stores[name]["internal"].append(
            timing["total_online_authorization"]
        )

    stores[name]["opa"].append(
        timing["opa_policy"]
    )

    stores[name]["ledger"].append(
        timing["ledger_anchoring"]
    )


def finalize(name, stores):
    data = stores[name]

    return {
        "mechanism": name,
        "success": data["success"],
        "failed": data["failed"],
        "external_http": summarize(
            data["external"]
        ),
        "internal_authorization": summarize(
            data["internal"]
        ),
        "opa_policy": summarize(
            data["opa"]
        ),
        "ledger_anchoring": summarize(
            data["ledger"]
        )
    }


def main():
    print("Preparing delegation artifacts...")

    ucan = make_ucan()
    zcap = make_zcap()
    coda = make_coda()

    stores = {
        "ucan": {
            "success": 0,
            "failed": 0,
            "external": [],
            "internal": [],
            "opa": [],
            "ledger": []
        },
        "zcap": {
            "success": 0,
            "failed": 0,
            "external": [],
            "internal": [],
            "opa": [],
            "ledger": []
        },
        "coda": {
            "success": 0,
            "failed": 0,
            "external": [],
            "internal": [],
            "opa": [],
            "ledger": []
        }
    }

    payloads = {
        "ucan": lambda: {
            "ucan_chain": ucan,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },

        "zcap": lambda: {
            "zcap_chain": zcap,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        },

        "coda": lambda: {
            "chain_of_delegation": coda,
            "resource": RESOURCE,
            "action": ACTION,
            "subject": "did:vendorB:VendorAgent",
            "max_depth": 2,
            "context": CONTEXT
        }
    }

    urls = {
        "ucan":
            f"{UCAN}/authorize-ucan",

        "zcap":
            f"{ZCAP}/authorize-zcap",

        "coda":
            f"{CODA}/issue-capability-from-cod"
    }

    orders = [
        ["ucan", "zcap", "coda"],
        ["zcap", "coda", "ucan"],
        ["coda", "ucan", "zcap"]
    ]

    total_rounds = WARMUP + ITERATIONS

    for round_index in range(total_rounds):
        order = orders[
            round_index % len(orders)
        ]

        is_warmup = round_index < WARMUP

        if not is_warmup:
            print(
                f"Measurement round "
                f"{round_index - WARMUP + 1}/"
                f"{ITERATIONS}",
                end="\r"
            )

        for name in order:
            result, elapsed_ms = post(
                urls[name],
                payloads[name]()
            )

            if is_warmup:
                continue

            record_result(
                name,
                result,
                elapsed_ms,
                stores
            )

    print()

    results = [
        finalize("ucan", stores),
        finalize("zcap", stores),
        finalize("coda", stores)
    ]

    print("\nDISTRIBUTED COMPARATIVE RESULTS")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
