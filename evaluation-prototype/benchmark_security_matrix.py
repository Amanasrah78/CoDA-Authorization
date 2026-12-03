import copy
import csv
import json
import time
import urllib.request
from pathlib import Path


FACTORY = "http://localhost:8001"
CODA = "http://localhost:8000"
UCAN = "http://localhost:8200"
ZCAP = "http://localhost:8300"

RESOURCE = "vendorB/diagnostics/compressor_7"
ACTION = "diagnose"

VALID_CONTEXT = {
    "asset": "compressor_7",
    "state": "maintenance",
    "temperature": 78,
    "productionMode": "normal"
}

INVALID_CONTEXT = {
    "asset": "compressor_7",
    "state": "maintenance",
    "temperature": 92,
    "productionMode": "normal"
}

SCOPE = {
    "resources": ["vendorB/diagnostics/*"],
    "actions": ["diagnose"]
}

AMPLIFIED_SCOPE = {
    "resources": ["vendorB/diagnostics/*"],
    "actions": ["diagnose", "shutdown"]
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


def record(rows, mechanism, test, expected, observed, passed, details):
    rows.append({
        "mechanism": mechanism,
        "test": test,
        "expected": expected,
        "observed": observed,
        "passed": passed,
        "details": details
    })


# ------------------------------------------------------------------
# CoDA helpers
# ------------------------------------------------------------------

def make_coda_chain(ttl=3600):
    root = post(
        FACTORY + "/issue-delegation",
        {
            "max_depth": 1,
            "ttl": ttl,
            "delegatee_did": "did:factoryA:TwinAgent",
            "scope": SCOPE,
            "context": "maintenance"
        }
    )

    child = post(
        FACTORY + "/issue-second-hop-delegation",
        {
            "parent_delegation_credential":
                root["delegation_credential"],
            "delegatee_did": "did:vendorB:VendorAgent",
            "ttl": ttl,
            "scope": SCOPE,
            "context": "maintenance"
        }
    )

    return root, child


def authorize_coda(chain, context=VALID_CONTEXT):
    return post(
        CODA + "/issue-capability-from-cod",
        {
            "chain_of_delegation": chain,
            "resource": RESOURCE,
            "action": ACTION,
            "context": context
        }
    )


# ------------------------------------------------------------------
# UCAN helpers
# ------------------------------------------------------------------

def make_ucan_chain(ttl=3600):
    root = post(
        UCAN + "/issue-root",
        {
            "aud": "did:factoryA:TwinAgent",
            "ttl": ttl,
            "cap": SCOPE
        }
    )

    child = post(
        UCAN + "/issue-child",
        {
            "parent_ucan": root["ucan"],
            "aud": "did:vendorB:VendorAgent",
            "ttl": ttl,
            "cap": SCOPE
        }
    )

    return root, child


def authorize_ucan(chain, context=VALID_CONTEXT):
    return post(
        UCAN + "/authorize-ucan",
        {
            "ucan_chain": chain,
            "resource": RESOURCE,
            "action": ACTION,
            "context": context
        }
    )


# ------------------------------------------------------------------
# ZCAP helpers
# ------------------------------------------------------------------

def make_zcap_chain(ttl=3600):
    root = post(
        ZCAP + "/issue-root",
        {
            "invoker": "did:factoryA:TwinAgent",
            "ttl": ttl,
            "allowedAction": ["diagnose"],
            "allowedResource": ["vendorB/diagnostics/*"]
        }
    )

    child = post(
        ZCAP + "/issue-child",
        {
            "parent_zcap": root["zcap"],
            "invoker": "did:vendorB:VendorAgent",
            "ttl": ttl,
            "allowedAction": ["diagnose"],
            "allowedResource": ["vendorB/diagnostics/*"]
        }
    )

    return root, child


def authorize_zcap(chain, context=VALID_CONTEXT):
    return post(
        ZCAP + "/authorize-zcap",
        {
            "zcap_chain": chain,
            "resource": RESOURCE,
            "action": ACTION,
            "context": context
        }
    )


# ------------------------------------------------------------------
# Test suite
# ------------------------------------------------------------------

def test_coda(rows):

    # 1. Valid chain
    root, child = make_coda_chain()

    result = authorize_coda([root, child])

    record(
        rows,
        "CoDA",
        "valid_chain",
        "accept",
        "accept" if result.get("issued") else "reject",
        result.get("issued") is True,
        result.get("reason", "authorized")
    )

    # 2. Scope amplification
    root_amp, _ = make_coda_chain()

    amplified = post(
        FACTORY + "/issue-second-hop-delegation",
        {
            "parent_delegation_credential":
                root_amp["delegation_credential"],
            "delegatee_did": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "scope": AMPLIFIED_SCOPE,
            "context": "maintenance"
        }
    )

    record(
        rows,
        "CoDA",
        "scope_amplification",
        "reject",
        "reject" if not amplified.get("issued") else "accept",
        amplified.get("issued") is False,
        amplified.get("reason", "")
    )

    # 3. Parent-link substitution
    root_a, _ = make_coda_chain()
    root_b, child_b = make_coda_chain()

    substituted = authorize_coda(
        [root_a, child_b]
    )

    record(
        rows,
        "CoDA",
        "parent_link_substitution",
        "reject",
        "reject" if not substituted.get("issued") else "accept",
        substituted.get("issued") is False,
        json.dumps(
            substituted.get(
                "cod_validation",
                substituted.get("reason", "")
            )
        )
    )

    # 4. Invalid operational context
    root_ctx, child_ctx = make_coda_chain()

    bad_context = authorize_coda(
        [root_ctx, child_ctx],
        INVALID_CONTEXT
    )

    record(
        rows,
        "CoDA",
        "invalid_operational_context",
        "reject",
        "reject" if not bad_context.get("issued") else "accept",
        bad_context.get("issued") is False,
        bad_context.get(
            "details",
            bad_context.get("reason", "")
        )
    )

    # 5. Prepare revocation test
    root_rev, child_rev = make_coda_chain()

    issued = authorize_coda(
        [root_rev, child_rev]
    )

    if not issued.get("issued"):
        raise RuntimeError(
            "CoDA revocation setup failed: "
            + json.dumps(issued, indent=2)
        )

    capability = issued.get("capability", {})
    ledger_record = issued.get("ledger_record", {})

    cod_hash = (
        capability.get("cod_hash")
        or capability.get("h_cod")
        or capability.get("h_CoD")
        or ledger_record.get("cod_hash")
    )

    if not cod_hash:
        raise RuntimeError(
            "Could not locate CoDA cod_hash in authorization response."
        )

    delegation_id = child_rev[
        "delegation_credential"
    ]["delegation_id"]

    revoke_result = post(
        CODA + "/revoke-delegation",
        {
            "delegation_id": delegation_id,
            "cod_hash": cod_hash,
            "reason": "comparative matrix test"
        }
    )

    verify_result = post(
        CODA + "/verify-capability",
        {
            "signed_capability":
                issued["signed_capability"]
        }
    )

    record(
        rows,
        "CoDA",
        "revocation",
        "reject_after_revocation",
        (
            "reject_after_revocation"
            if verify_result.get("valid") is False
            else "accepted_after_revocation"
        ),
        (
            revoke_result.get("revoked") is True
            and verify_result.get("valid") is False
        ),
        verify_result.get("reason", "")
    )


def test_ucan(rows):

    # 1. Valid chain
    root, child = make_ucan_chain()

    result = authorize_ucan(
        [root["ucan"], child["ucan"]]
    )

    record(
        rows,
        "UCAN-style",
        "valid_chain",
        "accept",
        "accept" if result.get("issued") else "reject",
        result.get("issued") is True,
        result.get("reason", "authorized")
    )

    # 2. Scope amplification
    root_amp, _ = make_ucan_chain()

    amplified = post(
        UCAN + "/issue-child",
        {
            "parent_ucan": root_amp["ucan"],
            "aud": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "cap": AMPLIFIED_SCOPE
        }
    )

    record(
        rows,
        "UCAN-style",
        "scope_amplification",
        "reject",
        "reject" if not amplified.get("issued") else "accept",
        amplified.get("issued") is False,
        amplified.get("reason", "")
    )

    # 3. Parent/proof substitution
    root_a, _ = make_ucan_chain()
    _, child_b = make_ucan_chain()

    substituted = authorize_ucan(
        [root_a["ucan"], child_b["ucan"]]
    )

    record(
        rows,
        "UCAN-style",
        "parent_link_substitution",
        "reject",
        "reject" if not substituted.get("issued") else "accept",
        substituted.get("issued") is False,
        json.dumps(
            substituted.get(
                "ucan_validation",
                substituted.get("reason", "")
            )
        )
    )

    # 4. Invalid context
    root_ctx, child_ctx = make_ucan_chain()

    bad_context = authorize_ucan(
        [root_ctx["ucan"], child_ctx["ucan"]],
        INVALID_CONTEXT
    )

    record(
        rows,
        "UCAN-style",
        "invalid_operational_context",
        "reject",
        "reject" if not bad_context.get("issued") else "accept",
        bad_context.get("issued") is False,
        bad_context.get(
            "details",
            bad_context.get("reason", "")
        )
    )

    # 5. Revocation
    root_rev, child_rev = make_ucan_chain()

    before = authorize_ucan(
        [root_rev["ucan"], child_rev["ucan"]]
    )

    child_cid = child_rev["ucan"]["cid"]

    revoke_result = post(
        UCAN + "/revoke",
        {
            "cid": child_cid
        }
    )

    after = authorize_ucan(
        [root_rev["ucan"], child_rev["ucan"]]
    )

    record(
        rows,
        "UCAN-style",
        "revocation",
        "reject_after_revocation",
        (
            "reject_after_revocation"
            if after.get("issued") is False
            else "accepted_after_revocation"
        ),
        (
            before.get("issued") is True
            and revoke_result.get("revoked") is True
            and after.get("issued") is False
        ),
        after.get("reason", "")
    )


def test_zcap(rows):

    # 1. Valid chain
    root, child = make_zcap_chain()

    result = authorize_zcap(
        [root["zcap"], child["zcap"]]
    )

    record(
        rows,
        "ZCAP-LD-style",
        "valid_chain",
        "accept",
        "accept" if result.get("issued") else "reject",
        result.get("issued") is True,
        result.get("reason", "authorized")
    )

    # 2. Scope amplification
    root_amp, _ = make_zcap_chain()

    amplified = post(
        ZCAP + "/issue-child",
        {
            "parent_zcap": root_amp["zcap"],
            "invoker": "did:vendorB:VendorAgent",
            "ttl": 3600,
            "allowedAction": [
                "diagnose",
                "shutdown"
            ],
            "allowedResource": [
                "vendorB/diagnostics/*"
            ]
        }
    )

    record(
        rows,
        "ZCAP-LD-style",
        "scope_amplification",
        "reject",
        "reject" if not amplified.get("issued") else "accept",
        amplified.get("issued") is False,
        amplified.get("reason", "")
    )

    # 3. Parent-link substitution
    root_a, _ = make_zcap_chain()
    _, child_b = make_zcap_chain()

    substituted = authorize_zcap(
        [root_a["zcap"], child_b["zcap"]]
    )

    record(
        rows,
        "ZCAP-LD-style",
        "parent_link_substitution",
        "reject",
        "reject" if not substituted.get("issued") else "accept",
        substituted.get("issued") is False,
        json.dumps(
            substituted.get(
                "zcap_validation",
                substituted.get("reason", "")
            )
        )
    )

    # 4. Invalid context
    root_ctx, child_ctx = make_zcap_chain()

    bad_context = authorize_zcap(
        [root_ctx["zcap"], child_ctx["zcap"]],
        INVALID_CONTEXT
    )

    record(
        rows,
        "ZCAP-LD-style",
        "invalid_operational_context",
        "reject",
        "reject" if not bad_context.get("issued") else "accept",
        bad_context.get("issued") is False,
        bad_context.get(
            "details",
            bad_context.get("reason", "")
        )
    )

    # 5. Revocation
    root_rev, child_rev = make_zcap_chain()

    before = authorize_zcap(
        [root_rev["zcap"], child_rev["zcap"]]
    )

    child_id = child_rev[
        "zcap"
    ]["capability_id"]

    revoke_result = post(
        ZCAP + "/revoke",
        {
            "capability_id": child_id
        }
    )

    after = authorize_zcap(
        [root_rev["zcap"], child_rev["zcap"]]
    )

    record(
        rows,
        "ZCAP-LD-style",
        "revocation",
        "reject_after_revocation",
        (
            "reject_after_revocation"
            if after.get("issued") is False
            else "accepted_after_revocation"
        ),
        (
            before.get("issued") is True
            and revoke_result.get("revoked") is True
            and after.get("issued") is False
        ),
        after.get("reason", "")
    )


def test_expiration(rows):
    print("Preparing 1-second credentials for expiration test...")

    coda_root, coda_child = make_coda_chain(ttl=1)
    ucan_root, ucan_child = make_ucan_chain(ttl=1)
    zcap_root, zcap_child = make_zcap_chain(ttl=1)

    print("Waiting for credentials to expire...")
    time.sleep(2)

    coda_result = authorize_coda(
        [coda_root, coda_child]
    )

    ucan_result = authorize_ucan(
        [
            ucan_root["ucan"],
            ucan_child["ucan"]
        ]
    )

    zcap_result = authorize_zcap(
        [
            zcap_root["zcap"],
            zcap_child["zcap"]
        ]
    )

    for mechanism, result in [
        ("CoDA", coda_result),
        ("UCAN-style", ucan_result),
        ("ZCAP-LD-style", zcap_result)
    ]:
        record(
            rows,
            mechanism,
            "expired_delegation",
            "reject",
            "reject" if not result.get("issued") else "accept",
            result.get("issued") is False,
            result.get("reason", "")
        )


def main():
    rows = []

    print("Testing CoDA...")
    test_coda(rows)

    print("Testing UCAN-style...")
    test_ucan(rows)

    print("Testing ZCAP-LD-style...")
    test_zcap(rows)

    print("Testing expiration...")
    test_expiration(rows)

    output = Path(
        "results/security_comparative_matrix.csv"
    )
    output.parent.mkdir(exist_ok=True)

    with open(output, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "mechanism",
                "test",
                "expected",
                "observed",
                "passed",
                "details"
            ]
        )
        writer.writeheader()
        writer.writerows(rows)

    print()
    print("=" * 78)
    print("COMPARATIVE SECURITY MATRIX")
    print("=" * 78)

    tests = [
        "valid_chain",
        "scope_amplification",
        "parent_link_substitution",
        "revocation",
        "invalid_operational_context",
        "expired_delegation"
    ]

    mechanisms = [
        "CoDA",
        "UCAN-style",
        "ZCAP-LD-style"
    ]

    for test in tests:
        print()
        print(test.upper())

        for mechanism in mechanisms:
            row = next(
                r for r in rows
                if r["mechanism"] == mechanism
                and r["test"] == test
            )

            status = (
                "PASS"
                if row["passed"]
                else "FAIL"
            )

            print(
                f"  {mechanism:15s} "
                f"{status:4s}  "
                f"{row['observed']}"
            )

    passed = sum(
        1 for row in rows
        if row["passed"]
    )

    print()
    print(
        f"TOTAL: {passed}/{len(rows)} tests passed"
    )

    print(
        "Results written to:",
        output
    )


if __name__ == "__main__":
    main()
