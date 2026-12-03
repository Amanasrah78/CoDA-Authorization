import time
import statistics
import requests

NUM_RUNS = 20

access_request = {
    "user": "charlie",
    "resource": "robot7",
    "action": "inspection",
    "risk": "medium",
    "threat_level": "high",
    "urgency": "normal"
}


def post_with_retry(url, payload):
    for attempt in range(10):
        try:
            start = time.perf_counter()
            response = requests.post(url, json=payload, timeout=5)
            elapsed_ms = (time.perf_counter() - start) * 1000
            return response.json(), elapsed_ms
        except requests.exceptions.ConnectionError:
            print("Service not ready yet. Retrying...")
            time.sleep(2)

    return {"error": "Service did not become ready"}, None


access_times = []
verify_times = []
revoke_times = []

allowed = 0
denied = 0

for i in range(NUM_RUNS):
    access_response, access_elapsed = post_with_retry(
        "http://domain-b-agent:8000/access-request",
        access_request
    )

    if access_elapsed is not None:
        access_times.append(access_elapsed)

    if access_response.get("decision") != "allow":
        denied += 1
        print(f"Run {i+1}: DENY")
        continue

    allowed += 1
    signed_permit = access_response["signed_permit"]
    permit_id = access_response["permit"]["permit_id"]

    verify_response, verify_elapsed = post_with_retry(
        "http://domain-b-agent:8000/verify-permit",
        {"signed_permit": signed_permit}
    )

    if verify_elapsed is not None:
        verify_times.append(verify_elapsed)

    revoke_response, revoke_elapsed = post_with_retry(
        "http://domain-b-agent:8000/revoke-permit",
        {"permit_id": permit_id}
    )

    if revoke_elapsed is not None:
        revoke_times.append(revoke_elapsed)

    selected_plan = access_response.get("selected_plan", {})

    print(
        f"Run {i+1}: "
        f"decision={access_response.get('decision')}, "
        f"plan={selected_plan.get('name')}, "
        f"cost={selected_plan.get('cost')}, "
        f"ttl={selected_plan.get('ttl')}, "
        f"access={round(access_elapsed, 3)} ms, "
        f"verify={round(verify_elapsed, 3)} ms, "
        f"revoke={round(revoke_elapsed, 3)} ms, "
        f"verify_valid={verify_response.get('valid')}, "
        f"revoked={revoke_response.get('revoked')}"
    )


def avg(values):
    return round(statistics.mean(values), 3) if values else None


print("\nBENCHMARK SUMMARY")
print(f"Total runs: {NUM_RUNS}")
print(f"Allowed: {allowed}")
print(f"Denied: {denied}")
print(f"Average access time: {avg(access_times)} ms")
print(f"Average verify time: {avg(verify_times)} ms")
print(f"Average revoke time: {avg(revoke_times)} ms")