import base64
import hashlib
import json
import time
import uuid

import jwt
from fastapi import FastAPI
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
import os
import requests

app = FastAPI(title="UCAN-Style Delegation Baseline")


# ---------------------------------------------------------------------------
# Identities and keys
# ---------------------------------------------------------------------------

FACTORY_A_DID = "did:factoryA:DAMA"
TWIN_AGENT_DID = "did:factoryA:TwinAgent"
VENDOR_AGENT_DID = "did:vendorB:VendorAgent"
VENDOR_B_DID = "did:vendorB:DAMB"

CAPABILITY_SECRET = "domain-b-permit-secret-key-32-bytes-minimum"
OPA_URL = os.getenv(
    "OPA_URL",
    "http://10.10.30.10:8181/v1/data/authz/allow"
)

LEDGER_URL = os.getenv(
    "LEDGER_URL",
    "http://10.10.30.10:9000"
)

factory_private_key = ed25519.Ed25519PrivateKey.generate()
factory_public_key = factory_private_key.public_key()

twin_private_key = ed25519.Ed25519PrivateKey.generate()
twin_public_key = twin_private_key.public_key()

EXTRA_DELEGATE_DIDS = [
    VENDOR_AGENT_DID,
    *[f"did:test:Agent{i}" for i in range(2, 11)]
]

EXTRA_PRIVATE_KEYS = {
    did: ed25519.Ed25519PrivateKey.generate()
    for did in EXTRA_DELEGATE_DIDS
}

EXTRA_PUBLIC_KEYS = {
    did: key.public_key()
    for did, key in EXTRA_PRIVATE_KEYS.items()
}

PUBLIC_KEYS = {
    FACTORY_A_DID: factory_public_key,
    TWIN_AGENT_DID: twin_public_key,
    **EXTRA_PUBLIC_KEYS,
}

PRIVATE_KEYS = {
    FACTORY_A_DID: factory_private_key,
    TWIN_AGENT_DID: twin_private_key,
    **EXTRA_PRIVATE_KEYS,
}

revoked_cids = set()


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------

def now_ms():
    return time.perf_counter() * 1000


def canonical_json(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def cid_for_token(token):
    return hashlib.sha256(
        canonical_json(token)
    ).hexdigest()


def resource_allowed(requested_resource, allowed_resources):
    for allowed_resource in allowed_resources:
        if allowed_resource.endswith("/*"):
            prefix = allowed_resource[:-2]
            if requested_resource.startswith(prefix):
                return True
        elif requested_resource == allowed_resource:
            return True

    return False


def capability_subset(child_cap, parent_cap):
    child_actions = set(child_cap.get("actions", []))
    parent_actions = set(parent_cap.get("actions", []))

    if not child_actions.issubset(parent_actions):
        return False

    child_resources = child_cap.get("resources", [])
    parent_resources = parent_cap.get("resources", [])

    for resource in child_resources:
        if not resource_allowed(resource, parent_resources):
            return False

    return True


def context_satisfies(context):
    if context.get("asset") != "compressor_7":
        return False, "Unexpected asset"

    if context.get("state") != "maintenance":
        return False, "Asset is not in maintenance mode"

    if context.get("temperature", 999) >= 85:
        return False, "Temperature constraint violated"

    if context.get("productionMode") == "critical":
        return False, "Production-critical state is not permitted"

    return True, None


def sign_token(token, issuer):
    private_key = PRIVATE_KEYS[issuer]

    signature = private_key.sign(
        canonical_json(token)
    )

    return {
        "token": token,
        "proof": {
            "type": "Ed25519Signature",
            "verificationMethod": issuer + "#key-1",
            "signature_b64":
                base64.b64encode(signature).decode()
        },
        "cid": cid_for_token(token)
    }


def verify_signature(envelope):
    token = envelope.get("token", {})
    proof = envelope.get("proof", {})

    issuer = token.get("iss")

    if issuer not in PUBLIC_KEYS:
        return False, "Unknown issuer"

    expected_vm = issuer + "#key-1"

    if proof.get("verificationMethod") != expected_vm:
        return False, "Unexpected verification method"

    try:
        signature = base64.b64decode(
            proof.get("signature_b64", "")
        )

        PUBLIC_KEYS[issuer].verify(
            signature,
            canonical_json(token)
        )

    except InvalidSignature:
        return False, "Invalid token signature"

    except Exception as exc:
        return False, f"Signature verification error: {str(exc)}"

    expected_cid = cid_for_token(token)

    if envelope.get("cid") != expected_cid:
        return False, "CID mismatch"

    return True, None


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {
        "status": "ok",
        "mechanism": "ucan_style"
    }


# ---------------------------------------------------------------------------
# Root UCAN-style delegation
# ---------------------------------------------------------------------------

@app.post("/issue-root")
def issue_root(request: dict):
    now = int(time.time())

    token = {
        "iss": FACTORY_A_DID,
        "aud": request.get(
            "aud",
            TWIN_AGENT_DID
        ),
        "cap": request.get(
            "cap",
            {
                "resources": ["vendorB/diagnostics/*"],
                "actions": ["diagnose"]
            }
        ),
        "nbf": now,
        "exp": now + request.get("ttl", 900),
        "prf": [],
        "nonce": str(uuid.uuid4())
    }

    envelope = sign_token(
        token,
        FACTORY_A_DID
    )

    return {
        "issued": True,
        "ucan": envelope
    }


# ---------------------------------------------------------------------------
# Child delegation
# ---------------------------------------------------------------------------

@app.post("/issue-child")
def issue_child(request: dict):
    parent = request.get("parent_ucan", {})
    parent_token = parent.get("token", {})

    valid, reason = verify_signature(parent)

    if not valid:
        return {
            "issued": False,
            "reason": reason
        }

    parent_cid = parent.get("cid")

    if parent_cid in revoked_cids:
        return {
            "issued": False,
            "reason": "Parent UCAN is revoked"
        }

    if parent_token.get("aud") != TWIN_AGENT_DID:
        return {
            "issued": False,
            "reason": "Parent audience is not TwinAgent"
        }

    now = int(time.time())

    requested_cap = request.get(
        "cap",
        parent_token.get("cap", {})
    )

    if not capability_subset(
        requested_cap,
        parent_token.get("cap", {})
    ):
        return {
            "issued": False,
            "reason": "Capability attenuation violation"
        }

    requested_exp = now + request.get("ttl", 600)

    child_exp = min(
        requested_exp,
        parent_token.get("exp", now)
    )

    token = {
        "iss": TWIN_AGENT_DID,
        "aud": request.get(
            "aud",
            VENDOR_AGENT_DID
        ),
        "cap": requested_cap,
        "nbf": now,
        "exp": child_exp,
        "prf": [parent_cid],
        "nonce": str(uuid.uuid4())
    }

    envelope = sign_token(
        token,
        TWIN_AGENT_DID
    )

    return {
        "issued": True,
        "ucan": envelope
    }


# ---------------------------------------------------------------------------
# Generic next-hop delegation for controlled depth experiments
# ---------------------------------------------------------------------------

@app.post("/issue-next-hop")
def issue_next_hop(request: dict):
    parent = request.get("parent_ucan", {})
    parent_token = parent.get("token", {})

    valid, reason = verify_signature(parent)

    if not valid:
        return {
            "issued": False,
            "reason": reason
        }

    parent_cid = parent.get("cid")

    if parent_cid in revoked_cids:
        return {
            "issued": False,
            "reason": "Parent UCAN is revoked"
        }

    issuer = parent_token.get("aud")

    if issuer not in PRIVATE_KEYS:
        return {
            "issued": False,
            "reason": "No signing key for parent audience",
            "issuer": issuer
        }

    next_aud = request.get("aud")

    if not next_aud:
        return {
            "issued": False,
            "reason": "aud is required"
        }

    now = int(time.time())

    requested_cap = request.get(
        "cap",
        parent_token.get("cap", {})
    )

    if not capability_subset(
        requested_cap,
        parent_token.get("cap", {})
    ):
        return {
            "issued": False,
            "reason": "Capability attenuation violation"
        }

    requested_exp = now + request.get("ttl", 3600)

    child_exp = min(
        requested_exp,
        parent_token.get("exp", now)
    )

    token = {
        "iss": issuer,
        "aud": next_aud,
        "cap": requested_cap,
        "nbf": now,
        "exp": child_exp,
        "prf": [parent_cid],
        "nonce": str(uuid.uuid4())
    }

    envelope = sign_token(
        token,
        issuer
    )

    return {
        "issued": True,
        "ucan": envelope
    }


# ---------------------------------------------------------------------------
# Chain validation
# ---------------------------------------------------------------------------

def validate_ucan_chain(chain, resource, action):
    if not chain:
        return {
            "valid": False,
            "reason": "UCAN chain is empty"
        }

    now = int(time.time())

    for index, envelope in enumerate(chain):
        valid, reason = verify_signature(envelope)

        if not valid:
            return {
                "valid": False,
                "reason": "Invalid UCAN token",
                "failed_index": index,
                "details": reason
            }

        token = envelope["token"]
        cid = envelope["cid"]

        if cid in revoked_cids:
            return {
                "valid": False,
                "reason": "UCAN token is revoked",
                "failed_index": index,
                "cid": cid
            }

        if not (
            token.get("nbf", 0)
            <= now
            <= token.get("exp", 0)
        ):
            return {
                "valid": False,
                "reason": "UCAN token is expired or not yet valid",
                "failed_index": index
            }

        if index > 0:
            previous = chain[index - 1]
            previous_token = previous["token"]

            if previous_token.get("aud") != token.get("iss"):
                return {
                    "valid": False,
                    "reason": "Issuer-audience continuity violation",
                    "failed_index": index
                }

            expected_parent_cid = previous.get("cid")
            proofs = token.get("prf", [])

            if expected_parent_cid not in proofs:
                return {
                    "valid": False,
                    "reason": "Proof-chain linkage violation",
                    "failed_index": index
                }

            if not capability_subset(
                token.get("cap", {}),
                previous_token.get("cap", {})
            ):
                return {
                    "valid": False,
                    "reason": "Capability attenuation violation",
                    "failed_index": index
                }

            if token.get("exp", 0) > previous_token.get("exp", 0):
                return {
                    "valid": False,
                    "reason": "Time attenuation violation",
                    "failed_index": index
                }

    terminal_token = chain[-1]["token"]

    if terminal_token.get("aud") != VENDOR_AGENT_DID:
        return {
            "valid": False,
            "reason": "Terminal audience mismatch"
        }

    terminal_cap = terminal_token.get("cap", {})

    if action not in terminal_cap.get("actions", []):
        return {
            "valid": False,
            "reason": "Requested action is outside UCAN capability"
        }

    if not resource_allowed(
        resource,
        terminal_cap.get("resources", [])
    ):
        return {
            "valid": False,
            "reason": "Requested resource is outside UCAN capability"
        }

    return {
        "valid": True,
        "chain_length": len(chain),
        "effective_capability": terminal_cap,
        "terminal_subject": terminal_token.get("aud")
    }


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------

@app.post("/authorize-ucan")
def authorize_ucan(request: dict):
    total_start = now_ms()

    chain = request.get("ucan_chain", [])
    resource = request.get("resource")
    action = request.get("action")
    context = request.get("context", {})

    if not resource or not action:
        return {
            "issued": False,
            "reason": "resource and action are required"
        }

    validation_start = now_ms()

    chain_result = validate_ucan_chain(
        chain,
        resource,
        action
    )

    validation_time_ms = now_ms() - validation_start

    if not chain_result.get("valid", False):
        return {
            "issued": False,
            "reason": "Invalid UCAN chain",
            "ucan_validation": chain_result,
            "timing_ms": {
                "ucan_validation": round(
                    validation_time_ms, 3
                ),
                "total_online_authorization": round(
                    now_ms() - total_start, 3
                )
            }
        }

    # ------------------------------------------------------
    # Persistent ancestor-revocation overlay for B2 parity
    # ------------------------------------------------------
    delegation_ids = [
        envelope.get("cid")
        for envelope in chain
        if envelope.get("cid")
    ]

    try:
        revocation_status = requests.post(
            f"{LEDGER_URL}/delegation-status",
            json={"delegation_ids": delegation_ids},
            timeout=5
        ).json()
    except Exception as exc:
        return {
            "issued": False,
            "reason": "Delegation revocation status check failed",
            "details": str(exc),
            "timing_ms": {
                "ucan_validation": round(
                    validation_time_ms, 3
                ),
                "total_online_authorization": round(
                    now_ms() - total_start, 3
                )
            }
        }

    if revocation_status.get("revoked", False):
        return {
            "issued": False,
            "reason": "UCAN chain contains revoked ancestor",
            "revoked_delegation_ids":
                revocation_status.get(
                    "revoked_delegation_ids", []
                ),
            "revocation_records":
                revocation_status.get(
                    "revocation_records", {}
                ),
            "timing_ms": {
                "ucan_validation": round(
                    validation_time_ms, 3
                ),
                "total_online_authorization": round(
                    now_ms() - total_start, 3
                )
            }
        }

    context_start = now_ms()

    context_ok, context_reason = context_satisfies(context)

    context_time_ms = now_ms() - context_start

    if not context_ok:
        return {
            "issued": False,
            "reason": "Operational context constraint violated",
            "details": context_reason,
            "timing_ms": {
                "ucan_validation": round(
                    validation_time_ms, 3
                ),
                "context_evaluation": round(
                    context_time_ms, 3
                ),
                "total_online_authorization": round(
                    now_ms() - total_start, 3
                )
            }
        }
    opa_start = now_ms()

    opa_input = {
        "input": {
            "delegation_valid": True,
            "subject": chain_result.get("terminal_subject"),
            "resource": resource,
            "action": action,
            "context": context
        }
    }

    try:
        opa_response = requests.post(
            OPA_URL,
            json=opa_input,
            timeout=5
        ).json()

        opa_allowed = opa_response.get("result", False)

    except Exception as exc:
        return {
            "issued": False,
            "reason": "Relying-domain policy evaluation failed",
            "details": str(exc),
            "timing_ms": {
                "ucan_validation": round(validation_time_ms, 3),
                "context_evaluation": round(context_time_ms, 3),
                "total_online_authorization": round(
                    now_ms() - total_start, 3
                )
            }
        }

    opa_time_ms = now_ms() - opa_start

    if not opa_allowed:
        return {
            "issued": False,
            "reason": "Relying-domain policy denied request",
            "timing_ms": {
                "ucan_validation": round(validation_time_ms, 3),
                "context_evaluation": round(context_time_ms, 3),
                "opa_policy": round(opa_time_ms, 3),
                "total_online_authorization": round(
                    now_ms() - total_start, 3
                )
            }
        }

    cap_start = now_ms()

    now = int(time.time())

    terminal = chain[-1]["token"]

    chain_cid_material = [
        envelope["cid"]
        for envelope in chain
    ]

    chain_hash = hashlib.sha256(
        canonical_json(chain_cid_material)
    ).hexdigest()

    capability = {
        "type": ["CapabilityPermit"],
        "capability_id":
            "cap-ucan-" + str(uuid.uuid4()),
        "issuer": VENDOR_B_DID,
        "subject": terminal.get("aud"),
        "resource": resource,
        "action": action,
        "scope_eff": terminal.get("cap"),
        "context": context,
        "ucan_chain_hash": chain_hash,
        "nonce": str(uuid.uuid4()),
        "iat": now,
        "exp": min(
            now + 300,
            terminal.get("exp", now)
        )
    }

    signed_capability = jwt.encode(
        capability,
        CAPABILITY_SECRET,
        algorithm="HS256"
    )

    capability_realization_time_ms = (
        now_ms() - cap_start
    )

    capability_hash = hashlib.sha256(
        signed_capability.encode()
    ).hexdigest()

    ledger_start = now_ms()

    try:
        ledger_response = requests.post(
            f"{LEDGER_URL}/anchor",
            json={
                "permit_id": capability["capability_id"],
                "permit_hash": capability_hash,
                "issuer": VENDOR_B_DID,
                "type": "CapabilityPermit",
                "cod_hash": chain_hash,
                "delegation_ids": delegation_ids
            },
            timeout=5
        ).json()

    except Exception as exc:
        return {
            "issued": False,
            "reason": "Accountability anchoring failed",
            "details": str(exc)
        }

    ledger_anchoring_time_ms = now_ms() - ledger_start

    total_time_ms = now_ms() - total_start

    return {
        "issued": True,
        "mechanism": "ucan_style",
        "capability": capability,
        "signed_capability": signed_capability,
        "ucan_validation": chain_result,
        "ledger_record": ledger_response,
        "timing_ms": {
            "ucan_validation": round(
                validation_time_ms, 3
            ),
            "context_evaluation": round(
                context_time_ms, 3
            ),
            "opa_policy": round(
                opa_time_ms, 3
            ),
	    "capability_realization": round(
                capability_realization_time_ms, 3
            ),
            "ledger_anchoring": round(
                ledger_anchoring_time_ms, 3
            ),
            "total_online_authorization": round(
                total_time_ms, 3
            )
        }
    }


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------

@app.post("/revoke")
def revoke(request: dict):
    cid = request.get("cid")

    if not cid:
        return {
            "revoked": False,
            "reason": "cid is required"
        }

    revoked_cids.add(cid)

    return {
        "revoked": True,
        "cid": cid
    }


# ---------------------------------------------------------------------------
# Validation-only endpoint for unique_coda experiment
# ---------------------------------------------------------------------------

@app.post("/validate-chain")
def validate_chain_endpoint(request: dict):
    return validate_ucan_chain(
        request.get("ucan_chain", []),
        request.get("resource"),
        request.get("action")
    )


# ---------------------------------------------------------------------------
# Realized-capability verification for unique_coda-B
# ---------------------------------------------------------------------------

@app.post("/verify-capability")
def verify_realized_capability(request: dict):
    total_start = now_ms()

    signed_capability = request.get("signed_capability")

    if not signed_capability:
        return {
            "valid": False,
            "reason": "signed_capability is required"
        }

    try:
        decode_start = now_ms()

        decoded = jwt.decode(
            signed_capability,
            CAPABILITY_SECRET,
            algorithms=["HS256"]
        )

        decode_time_ms = now_ms() - decode_start

        capability_id_value = decoded.get("capability_id")

        ledger_start = now_ms()

        ledger_status = requests.post(
            f"{LEDGER_URL}/status",
            json={"permit_id": capability_id_value},
            timeout=5
        ).json()

        ledger_time_ms = now_ms() - ledger_start

        if not ledger_status.get("found", False):
            return {
                "valid": False,
                "reason": "Capability is not anchored",
                "capability_id": capability_id_value
            }

        if ledger_status["record"].get("status") == "revoked":
            return {
                "valid": False,
                "reason": "Capability has been revoked",
                "capability_id": capability_id_value,
                "timing_ms": {
                    "jwt_decode": round(decode_time_ms, 3),
                    "ledger_status": round(ledger_time_ms, 3),
                    "total": round(now_ms() - total_start, 3)
                }
            }

        hash_start = now_ms()

        computed_hash = hashlib.sha256(
            signed_capability.encode()
        ).hexdigest()

        stored_hash = ledger_status["record"].get(
            "permit_hash"
        )

        hash_time_ms = now_ms() - hash_start

        if computed_hash != stored_hash:
            return {
                "valid": False,
                "reason": "Capability hash mismatch",
                "capability_id": capability_id_value
            }

        return {
            "valid": True,
            "capability": decoded,
            "ledger_record": ledger_status["record"],
            "timing_ms": {
                "jwt_decode": round(decode_time_ms, 3),
                "ledger_status": round(ledger_time_ms, 3),
                "hash_check": round(hash_time_ms, 3),
                "total": round(now_ms() - total_start, 3)
            }
        }

    except jwt.ExpiredSignatureError:
        return {
            "valid": False,
            "reason": "Capability expired"
        }

    except jwt.InvalidTokenError:
        return {
            "valid": False,
            "reason": "Invalid capability signature"
        }


# ---------------------------------------------------------------------------
# TEST ONLY: clear native in-memory UCAN revocation state
# ---------------------------------------------------------------------------

@app.post("/clear-native-revocation-test-only")
def clear_native_revocation_test_only():
    count = len(revoked_cids)
    revoked_cids.clear()

    return {
        "cleared": True,
        "previous_count": count,
        "current_count": len(revoked_cids)
    }


# ---------------------------------------------------------------------------
# TEST ONLY: post-issuance revocation propagation overlay for unique_coda-B2
# ---------------------------------------------------------------------------

@app.post("/revoke-with-propagation-test-only")
def revoke_with_propagation_test_only(request: dict):
    """
    Experiment-only parity overlay.

    Preserves native UCAN-style delegation revocation while additionally
    invalidating all previously realized capabilities anchored under the
    same UCAN chain hash.

    This endpoint is not part of the native baseline profile.
    """
    total_start = now_ms()

    cid = request.get("cid")
    chain = request.get("ucan_chain", [])
    reason = request.get(
        "reason",
        "ancestor delegation revoked"
    )

    if not cid:
        return {
            "revoked": False,
            "reason": "cid is required"
        }

    if not chain:
        return {
            "revoked": False,
            "reason": "ucan_chain is required"
        }

    chain_cids = [
        envelope.get("cid")
        for envelope in chain
    ]

    if any(value is None for value in chain_cids):
        return {
            "revoked": False,
            "reason": "UCAN chain contains a missing cid"
        }

    if cid not in chain_cids:
        return {
            "revoked": False,
            "reason": "Revoked cid is not present in supplied UCAN chain"
        }

    # Use exactly the same chain-hash construction as capability realization.
    chain_hash = hashlib.sha256(
        canonical_json(chain_cids)
    ).hexdigest()

    # Preserve the baseline's native delegation-revocation state.
    revoked_cids.add(cid)

    propagation_start = now_ms()

    try:
        ledger_response = requests.post(
            f"{LEDGER_URL}/revoke-by-cod-hash",
            json={
                "cod_hash": chain_hash,
                "reason": reason
            },
            timeout=5
        ).json()
    except Exception as exc:
        return {
            "revoked": True,
            "propagated": False,
            "cid": cid,
            "chain_hash": chain_hash,
            "reason": "Accountability propagation failed",
            "details": str(exc),
            "timing_ms": {
                "total": round(now_ms() - total_start, 3)
            }
        }

    propagation_time_ms = now_ms() - propagation_start

    return {
        "revoked": True,
        "propagated": ledger_response.get("revoked", False),
        "cid": cid,
        "chain_hash": chain_hash,
        "capability_invalidation": {
            "revoked_count": ledger_response.get(
                "revoked_count",
                0
            )
        },
        "timing_ms": {
            "propagation": round(propagation_time_ms, 3),
            "total": round(now_ms() - total_start, 3)
        }
    }
