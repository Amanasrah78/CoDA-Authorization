import json
import subprocess
import time

PAYLOAD_FILE = "payloads/fresh_3hop_capability_request.json"
ENDPOINT_CAP = "http://localhost:8000/issue-capability-from-cod"
ENDPOINT_STATS = "http://localhost:8000/pipeline-stats"

def run(cmd):
    return subprocess.check_output(cmd, shell=True, text=True)

def post_json(url, payload_path):
    cmd = f"curl -s -X POST {url} -H 'Content-Type: application/json' -d @{payload_path}"
    return json.loads(run(cmd))

def get_json(url):
    cmd = f"curl -s {url}"
    return json.loads(run(cmd))

success = 0
failed = 0

for i in range(100):
    response = post_json(ENDPOINT_CAP, PAYLOAD_FILE)

    if response.get("issued"):
        success += 1
        print(f"Run {i+1}: success")
    else:
        failed += 1
        print(f"Run {i+1}: failed")
        print(json.dumps(response, indent=2))

    time.sleep(0.05)

print("\nSuccessful runs:", success)
print("Failed runs:", failed)

print("\nPipeline statistics:")
stats = get_json(ENDPOINT_STATS)
print(json.dumps(stats, indent=2))