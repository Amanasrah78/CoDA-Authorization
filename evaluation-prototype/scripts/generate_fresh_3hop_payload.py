import json
import subprocess
from pathlib import Path

DOMAIN_A = "http://localhost:8001"
VENDOR_B = "http://localhost:8000"

OUT_FILE = "payloads/fresh_3hop_capability_request.json"

RESOURCE = "vendorB/diagnostics/motor-7"
ACTION = "read-status"

def run(cmd):
    return subprocess.check_output(cmd, shell=True, text=True)

def post_json(url, payload):
    payload_text = json.dumps(payload)
    cmd = (
        f"curl -s -X POST {url} "
        f"-H 'Content-Type: application/json' "
        f"-d '{payload_text}'"
    )
    return json.loads(run(cmd))

def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

# Step 1: DAMA -> TwinAgent
r1 = post_json(
    f"{DOMAIN_A}/issue-delegation",
    {
        "delegatee_did": "did:factoryA:TwinAgent",
        "scope": {
            "resources": [RESOURCE],
            "actions": [ACTION]
        },
        "ttl": 3600,
        "max_depth": 3,
        "context": "maintenance"
    }
)

if not r1.get("issued"):
    raise RuntimeError(r1)

d1 = {
    "delegation_credential": r1["delegation_credential"],
    "proof": r1["proof"]
}

# Step 2: TwinAgent -> DAMB
r2 = post_json(
    f"{DOMAIN_A}/issue-second-hop-delegation",
    {
        "parent_delegation_credential": r1["delegation_credential"],
        "delegatee_did": "did:vendorB:DAMB",
        "scope": {
            "resources": [RESOURCE],
            "actions": [ACTION]
        },
        "ttl": 1800,
        "context": "maintenance"
    }
)

if not r2.get("issued"):
    raise RuntimeError(r2)

d2 = {
    "delegation_credential": r2["delegation_credential"],
    "proof": r2["proof"]
}

# Step 3: DAMB -> VendorAgent
r3 = post_json(
    f"{DOMAIN_A}/issue-third-hop-delegation",
    {
        "parent_delegation_credential": r2["delegation_credential"],
        "delegatee_did": "did:vendorB:VendorAgent",
        "scope": {
            "resources": [RESOURCE],
            "actions": [ACTION]
        },
        "ttl": 900,
        "context": "maintenance"
    }
)

if not r3.get("issued"):
    raise RuntimeError(r3)

d3 = {
    "delegation_credential": r3["delegation_credential"],
    "proof": r3["proof"]
}

payload = {
    "chain_of_delegation": [d1, d2, d3],
    "resource": RESOURCE,
    "action": ACTION,
    "subject": "did:vendorB:VendorAgent",
    "max_depth": 3
}

write_json(OUT_FILE, payload)

print(f"Generated {OUT_FILE}")

test = post_json(f"{VENDOR_B}/issue-capability-from-cod", payload)

if not test.get("issued"):
    print(json.dumps(test, indent=2))
    raise RuntimeError("Generated payload failed validation")

print("Payload validated successfully")