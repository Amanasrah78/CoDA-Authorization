import json
import time
import uuid
import argparse
from pathlib import Path


def make_delegation(i, depth, valid_from, valid_until):
    if i == 1:
        issuer = "did:factoryA:DAMA"
        delegator = "did:factoryA:DAMA"
        delegatee = "did:factoryA:TwinAgent"
        resources = ["vendorB/diagnostics/*"]
        actions = ["read-status", "diagnose"]
    else:
        issuer = f"did:test:Agent{i-1}"
        delegator = f"did:test:Agent{i-1}"
        delegatee = f"did:test:Agent{i}"
        resources = ["vendorB/diagnostics/motor-7"]
        actions = ["read-status"]

    return {
        "type": ["DelegationCredential"],
        "delegation_id": f"dc-depth-{depth}-hop-{i}-{uuid.uuid4()}",
        "issuer": issuer,
        "from": delegator,
        "to": delegatee,
        "scope": {
            "resources": resources,
            "actions": actions
        },
        "constraints": {
            "valid_from": valid_from,
            "valid_until": valid_until,
            "max_depth": depth - i + 1,
            "context": "maintenance"
        },
        "status": "active",
        "iat": valid_from
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--depth", type=int, required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    now = int(time.time())
    valid_until = now + 3600

    cod = []
    for i in range(1, args.depth + 1):
        vc = make_delegation(i, args.depth, now, valid_until)
        cod.append({
            "delegation_credential": vc,
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "Ed25519",
                "verificationMethod": "did:factoryA:DAMA#key-1",
                "signature_b64": "TEST_SIGNATURE_PLACEHOLDER"
            }
        })

    payload = {
        "chain_of_delegation": cod,
        "resource": "vendorB/diagnostics/motor-7",
        "action": "read-status",
        "subject": cod[-1]["delegation_credential"]["to"]
    }

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    with open(output, "w") as f:
        json.dump(payload, f, indent=2)

    print(f"Generated {args.depth}-hop CoD payload: {output}")


if __name__ == "__main__":
    main()