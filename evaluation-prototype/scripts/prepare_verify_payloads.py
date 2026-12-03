import json
import subprocess
from pathlib import Path

ISSUE_URL = "http://localhost:8000/issue-capability-from-cod"

def run(cmd):
    return subprocess.check_output(cmd, shell=True, text=True)

def post_payload(payload_path):
    cmd = (
        f"curl -s -X POST {ISSUE_URL} "
        f"-H 'Content-Type: application/json' "
        f"-d @{payload_path}"
    )
    return json.loads(run(cmd))

def write_json(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)

for depth in range(1, 11):
    payload_path = f"payloads/depth_scalability_{depth}hop.json"
    response = post_payload(payload_path)

    if not response.get("issued"):
        raise RuntimeError(f"{depth}-hop issuance failed: {response}")

    signed_capability = response["signed_capability"]

    verify_payload = {
        "signed_capability": signed_capability
    }

    out = f"payloads/verify_capability_{depth}hop.json"
    write_json(out, verify_payload)

    print(f"Generated {out}")