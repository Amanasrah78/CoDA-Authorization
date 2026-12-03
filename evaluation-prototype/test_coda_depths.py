import json
import urllib.request


FACTORY = "http://localhost:8001"
VENDOR = "http://localhost:8000"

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
    return json.loads(
        urllib.request.urlopen(req).read()
    )


def delegatee_for_position(position, total_depth):
    # position is 1-based credential position.
    if position == total_depth:
        return "did:vendorB:VendorAgent"

    if position == 1:
        return "did:factoryA:TwinAgent"

    return f"did:test:Agent{position}"


def make_chain(depth):
    root = post(
        FACTORY + "/issue-delegation",
        {
            "max_depth": depth - 1,
            "ttl": 3600,
            "delegatee_did":
                delegatee_for_position(1, depth),
            "scope": SCOPE,
            "context": "maintenance"
        }
    )

    if not root.get("issued"):
        raise RuntimeError(root)

    chain = [root]
    parent = root["delegation_credential"]

    for position in range(2, depth + 1):
        child = post(
            FACTORY + "/issue-next-hop-delegation",
            {
                "parent_delegation_credential": parent,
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
                f"Depth {depth}, position "
                f"{position}: {child}"
            )

        chain.append(child)
        parent = child["delegation_credential"]

    return chain


for depth in [1, 2, 4, 6, 8, 10]:
    chain = make_chain(depth)

    result = post(
        VENDOR + "/issue-capability-from-cod",
        {
            "chain_of_delegation": chain,
            "max_depth": depth - 1,
            "resource": RESOURCE,
            "action": ACTION,
            "context": CONTEXT
        }
    )

    print()
    print("DEPTH:", depth)
    print("CHAIN LENGTH:", len(chain))
    print("ISSUED:", result.get("issued"))

    if not result.get("issued"):
        print(json.dumps(result, indent=2))
    else:
        print(
            "COD VALIDATION MS:",
            result["timing_ms"]["cod_validation"]
        )
        print(
            "CONTEXT MS:",
            result["timing_ms"]["context_evaluation"]
        )
        print(
            "CAPABILITY MS:",
            result["timing_ms"]["capability_realization"]
        )
