import json
import subprocess
from pathlib import Path

BASE_CHAIN_FILE = "payloads/depth_scalability_4hop.json"
NEXT_HOP_REQUEST = "payloads/issue_next_hop_depth10.json"
ENDPOINT_DELEGATE = "http://localhost:8001/issue-third-hop-delegation"
ENDPOINT_CAP = "http://localhost:8000/issue-capability-from-cod"

def run(cmd):
    return subprocess.check_output(cmd, shell=True, text=True)

def post_json(url, payload_path):
    cmd = f"curl -s -X POST {url} -H 'Content-Type: application/json' -d @{payload_path}"
    return json.loads(run(cmd))

def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

chain_payload = json.load(open(BASE_CHAIN_FILE))
chain = chain_payload["chain_of_delegation"]

for depth in range(5, 11):
    if depth == 5:
        new_step = {
            "delegation_credential": {
                "type": ["DelegationCredential"],
                "delegation_id": "dc-528f8ab7-beff-40ab-ba49-74c13c325dd2",
                "issuer": "did:test:Agent4",
                "from": "did:test:Agent4",
                "to": "did:test:Agent5",
                "scope": {"resources": ["vendorB/diagnostics/motor-7"], "actions": ["read-status"]},
                "constraints": {
                    "valid_from": 1782503354,
                    "valid_until": 1782508574,
                    "max_depth": 6,
                    "context": "maintenance"
                },
                "status": "active",
                "parent_delegation_id": "dc-e5ac712d-3e4a-477b-9481-d52bbf7c9d42",
                "iat": 1782503354
            },
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "Ed25519",
                "verificationMethod": "did:factoryA:DAMA#key-1",
                "signature_b64": "oNjUwg7Fp5n0NNxnLDS3DvaGts38jVBmrA2DUoON7Q+OYLZvFxzMhvn1aGog+nsWwkJ1M5UQt4a8y+em0Wn8Cg=="
            }
        }
    else:
        parent_dc = chain[-1]["delegation_credential"]
        req = {
            "parent_delegation_credential": parent_dc,
            "delegatee_did": f"did:test:Agent{depth}",
            "scope": {"resources": ["vendorB/diagnostics/motor-7"], "actions": ["read-status"]},
            "ttl": 7200,
            "context": "maintenance"
        }
        write_json(NEXT_HOP_REQUEST, req)
        resp = post_json(ENDPOINT_DELEGATE, NEXT_HOP_REQUEST)
        if not resp.get("issued"):
            raise RuntimeError(resp)
        new_step = {
            "delegation_credential": resp["delegation_credential"],
            "proof": resp["proof"]
        }

    chain.append(new_step)

    payload = {
        "chain_of_delegation": chain.copy(),
        "resource": "vendorB/diagnostics/motor-7",
        "action": "read-status",
        "subject": f"did:test:Agent{depth}"
    }

    out = f"payloads/depth_scalability_{depth}hop.json"
    write_json(out, payload)
    print(f"Generated {out}")

    test = post_json(ENDPOINT_CAP, out)
    if not test.get("issued"):
        raise RuntimeError(test)
    print(f"Validated {depth}-hop payload")