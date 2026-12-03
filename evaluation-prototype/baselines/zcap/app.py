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

app = FastAPI(title="ZCAP-LD-Style Delegation Baseline")


# ---------------------------------------------------------------------------
# Identities and keys
# ---------------------------------------------------------------------------

ROOT_CONTROLLER = "did:factoryA:DAMA"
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

root_private_key = ed25519.Ed25519PrivateKey.generate()
root_public_key = root_private_key.public_key()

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
    ROOT_CONTROLLER: root_public_key,
    TWIN_AGENT_DID: twin_public_key,
    **EXTRA_PUBLIC_KEYS,
}

PRIVATE_KEYS = {
    ROOT_CONTROLLER: root_private_key,
    TWIN_AGENT_DID: twin_private_key,
    **EXTRA_PRIVATE_KEYS,
}

revoked_capabilities = set()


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


def capability_id(capability):
    return hashlib.sha256(
        canonical_json(capability)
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


def scope_subset(child_scope, parent_scope):
    child_actions = set(child_scope.get("actions", []))
    parent_actions = set(parent_scope.get("actions", []))

    if not child_actions.issubset(parent_actions):
        return False

    child_resources = child_scope.get("resources", [])
    parent_resources = parent_scope.get("resources", [])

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


def sign_capability(capability, controller):
    private_key = PRIVATE_KEYS[controller]

    signature = private_key.sign(
        canonical_json(capability)
    )

    cid = capability_id(capability)

    return {
        "capability": capability,
        "proof": {
            "type": "Ed25519Signature2020",
            "verificationMethod": controller + "#key-1",
            "proofPurpose": "capabilityDelegation",
            "signature_b64":
                base64.b64encode(signature).decode()
        },
        "capability_id": cid
    }


def verify_capability_signature(envelope):
    capability = envelope.get("capability", {})
    proof = envelope.get("proof", {})

    controller = capability.get("controller")

    if controller not in PUBLIC_KEYS:
        return False, "Unknown capability controller"

    expected_vm = controller + "#key-1"

    if proof.get("verificationMethod") != expected_vm:
        return False, "Unexpected verification method"

    if proof.get("proofPurpose") != "capabilityDelegation":
        return False, "Unexpected proof purpose"

    try:
        signature = base64.b64decode(
            proof.get("signature_b64", "")
        )

        PUBLIC_KEYS[controller].verify(
            signature,
            canonical_json(capability)
        )

    except InvalidSignature:
        return False, "Invalid capability signature"

    except Exception as exc:
        return False, f"Signature verification error: {str(exc)}"

    expected_id = capability_id(capability)

    if envelope.get("capability_id") != expected_id:
        return False, "Capability identifier mismatch"

    return True, None


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {
        "status": "ok",
        "mechanism": "zcap_ld_style"
    }


# ---------------------------------------------------------------------------
# Root capability
# ---------------------------------------------------------------------------

@app.post("/issue-root")
def issue_root(request: dict):
    now = int(time.time())

    capability = {
        "type": ["ZcapDelegatedCapability"],
        "controller": ROOT_CONTROLLER,
        "invoker": request.get(
            "invoker",
            TWIN_AGENT_DID
        ),
        "allowedAction": request.get(
            "allowedAction",
            ["diagnose"]
        ),
        "allowedResource": request.get(
            "allowedResource",
            ["vendorB/diagnostics/*"]
        ),
        "parentCapability": None,
        "validFrom": now,
        "validUntil": now + request.get("ttl", 900),
        "nonce": str(uuid.uuid4())
    }

    envelope = sign_capability(
        capability,
        ROOT_CONTROLLER
    )

    return {
        "issued": True,
        "zcap": envelope
    }


# ---------------------------------------------------------------------------
# Child capability
# ---------------------------------------------------------------------------

@app.post("/issue-child")
def issue_child(request: dict):
    parent = request.get("parent_zcap", {})

    valid, reason = verify_capability_signature(parent)

    if not valid:
        return {
            "issued": False,
            "reason": reason
        }

    parent_cap = parent["capability"]
    parent_id = parent["capability_id"]

    if parent_id in revoked_capabilities:
        return {
            "issued": False,
            "reason": "Parent capability is revoked"
        }

    if parent_cap.get("invoker") != TWIN_AGENT_DID:
        return {
            "issued": False,
            "reason": "Parent invoker is not TwinAgent"
        }

    requested_scope = {
        "actions": request.get(
            "allowedAction",
            parent_cap.get("allowedAction", [])
        ),
        "resources": request.get(
            "allowedResource",
            parent_cap.get("allowedResource", [])
        )
    }

    parent_scope = {
        "actions": parent_cap.get("allowedAction", []),
        "resources": parent_cap.get("allowedResource", [])
    }

    if not scope_subset(
        requested_scope,
        parent_scope
    ):
        return {
            "issued": False,
            "reason": "Capability attenuation violation"
        }

    now = int(time.time())

    requested_exp = now + request.get("ttl", 600)

    child_exp = min(
        requested_exp,
        parent_cap.get("validUntil", now)
    )

    capability = {
        "type": ["ZcapDelegatedCapability"],
        "controller": TWIN_AGENT_DID,
        "invoker": request.get(
            "invoker",
            VENDOR_AGENT_DID
        ),
        "allowedAction": requested_scope["actions"],
        "allowedResource": requested_scope["resources"],
        "parentCapability": parent_id,
        "validFrom": now,
        "validUntil": child_exp,
        "nonce": str(uuid.uuid4())
    }

    envelope = sign_capability(
        capability,
        TWIN_AGENT_DID
    )

    return {
        "issued": True,
        "zcap": envelope
    }


# ---------------------------------------------------------------------------
# Generic next-hop delegation for controlled depth experiments
# ---------------------------------------------------------------------------

@app.post("/issue-next-hop")
def issue_next_hop(request: dict):
    parent = request.get("parent_zcap", {})

    valid, reason = verify_capability_signature(parent)

    if not valid:
        return {
            "issued": False,
            "reason": reason
        }

    parent_cap = parent.get("capability", {})
    parent_id = parent.get("capability_id")

    if parent_id in revoked_capabilities:
        return {
            "issued": False,
            "reason": "Parent capability is revoked"
        }

    issuer = parent_cap.get("invoker")

    if issuer not in PRIVATE_KEYS:
        return {
            "issued": False,
            "reason": "No signing key for parent invoker",
            "controller": issuer
        }

    next_invoker = request.get("invoker")

    if not next_invoker:
        return {
            "issued": False,
            "reason": "invoker is required"
        }

    requested_scope = {
        "actions": request.get(
            "allowedAction",
            parent_cap.get("allowedAction", [])
        ),
        "resources": request.get(
            "allowedResource",
            parent_cap.get("allowedResource", [])
        )
    }

    parent_scope = {
        "actions": parent_cap.get("allowedAction", []),
        "resources": parent_cap.get("allowedResource", [])
    }

    if not scope_subset(
        requested_scope,
        parent_scope
    ):
        return {
            "issued": False,
            "reason": "Capability attenuation violation"
        }

    now = int(time.time())

    requested_exp = now + request.get("ttl", 3600)

    child_exp = min(
        requested_exp,
        parent_cap.get("validUntil", now)
    )

    capability = {
        "type": ["ZcapDelegatedCapability"],
        "controller": issuer,
        "invoker": next_invoker,
        "allowedAction": requested_scope["actions"],
        "allowedResource": requested_scope["resources"],
        "parentCapability": parent_id,
        "validFrom": now,
        "validUntil": child_exp,
        "nonce": str(uuid.uuid4())
    }

    envelope = sign_capability(
        capability,
        issuer
    )

    return {
        "issued": True,
        "zcap": envelope
    }


# ---------------------------------------------------------------------------
# Chain validation
# ---------------------------------------------------------------------------

def validate_zcap_chain(chain, resource, action):
    if not chain:
        return {
            "valid": False,
            "reason": "ZCAP chain is empty"
        }

    now = int(time.time())

    for index, envelope in enumerate(chain):
        valid, reason = verify_capability_signature(envelope)

        if not valid:
            return {
                "valid": False,
                "reason": "Invalid ZCAP",
                "failed_index": index,
                "details": reason
            }

        capability = envelope["capability"]
        cap_id = envelope["capability_id"]

        if cap_id in revoked_capabilities:
            return {
                "valid": False,
                "reason": "ZCAP is revoked",
                "failed_index": index,
                "capability_id": cap_id
            }

        if not (
            capability.get("validFrom", 0)
            <= now
            <= capability.get("validUntil", 0)
        ):
            return {
                "valid": False,
                "reason": "ZCAP is expired or not yet valid",
                "failed_index": index
            }

        if index > 0:
            previous = chain[index - 1]
            previous_cap = previous["capability"]

            if previous_cap.get("invoker") != capability.get("controller"):
                return {
                    "valid": False,
                    "reason": "Controller-invoker continuity violation",
                    "failed_index": index
                }

            expected_parent = previous.get("capability_id")

            if capability.get("parentCapability") != expected_parent:
                return {
                    "valid": False,
                    "reason": "parentCapability linkage violation",
                    "failed_index": index
                }

            current_scope = {
                "actions": capability.get("allowedAction", []),
                "resources": capability.get("allowedResource", [])
            }

            previous_scope = {
                "actions": previous_cap.get("allowedAction", []),
                "resources": previous_cap.get("allowedResource", [])
            }

            if not scope_subset(
                current_scope,
                previous_scope
            ):
                return {
                    "valid": False,
                    "reason": "Capability attenuation violation",
                    "failed_index": index
                }

            if (
                capability.get("validUntil", 0)
                > previous_cap.get("validUntil", 0)
            ):
                return {
                    "valid": False,
                    "reason": "Validity attenuation violation",
                    "failed_index": index
                }

    terminal = chain[-1]["capability"]

    if terminal.get("invoker") != VENDOR_AGENT_DID:
        return {
            "valid": False,
            "reason": "Terminal invoker mismatch"
        }

    if action not in terminal.get("allowedAction", []):
        return {
            "valid": False,
            "reason": "Requested action is outside ZCAP authority"
        }

    if not resource_allowed(
        resource,
        terminal.get("allowedResource", [])
    ):
        return {
            "valid": False,
            "reason": "Requested resource is outside ZCAP authority"
        }

    effective_scope = {
        "resources": terminal.get("allowedResource", []),
        "actions": terminal.get("allowedAction", [])
    }

    return {
        "valid": True,
        "chain_length": len(chain),
        "effective_scope": effective_scope,
        "terminal_invoker": terminal.get("invoker")
    }


# ---------------------------------------------------------------------------
# Authorization
# ---------------------------------------------------------------------------

@app.post("/authorize-zcap")
def authorize_zcap(request: dict):
    total_start = now_ms()

    chain = request.get("zcap_chain", [])
    resource = request.get("resource")
    action = request.get("action")
    context = request.get("context", {})

    if not resource or not action:
        return {
            "issued": False,
            "reason": "resource and action are required"
        }

    validation_start = now_ms()

    chain_result = validate_zcap_chain(
        chain,
        resource,
        action
    )

    validation_time_ms = now_ms() - validation_start

    if not chain_result.get("valid", False):
        return {
            "issued": False,
            "reason": "Invalid ZCAP chain",
            "zcap_validation": chain_result,
            "timing_ms": {
                "zcap_validation": round(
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
                "zcap_validation": round(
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
            "subject": chain_result.get("terminal_invoker"),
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
                "zcap_validation": round(validation_time_ms, 3),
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
                "zcap_validation": round(validation_time_ms, 3),
                "context_evaluation": round(context_time_ms, 3),
                "opa_policy": round(opa_time_ms, 3),
                "total_online_authorization": round(
                    now_ms() - total_start, 3
                )
            }
        }

    cap_start = now_ms()

    now = int(time.time())

    terminal = chain[-1]["capability"]

    chain_ids = [
        envelope["capability_id"]
        for envelope in chain
    ]

    chain_hash = hashlib.sha256(
        canonical_json(chain_ids)
    ).hexdigest()

    capability = {
        "type": ["CapabilityPermit"],
        "capability_id":
            "cap-zcap-" + str(uuid.uuid4()),
        "issuer": VENDOR_B_DID,
        "subject": terminal.get("invoker"),
        "resource": resource,
        "action": action,
        "scope_eff": chain_result.get("effective_scope"),
        "context": context,
        "zcap_chain_hash": chain_hash,
        "nonce": str(uuid.uuid4()),
        "iat": now,
        "exp": min(
            now + 300,
            terminal.get("validUntil", now)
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
                "cod_hash": chain_hash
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
        "mechanism": "zcap_ld_style",
        "capability": capability,
        "signed_capability": signed_capability,
        "zcap_validation": chain_result,
        "ledger_record": ledger_response,
        "timing_ms": {
            "zcap_validation": round(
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
    capability_id_value = request.get("capability_id")

    if not capability_id_value:
        return {
            "revoked": False,
            "reason": "capability_id is required"
        }

    revoked_capabilities.add(
        capability_id_value
    )

    return {
        "revoked": True,
        "capability_id": capability_id_value
    }


# ---------------------------------------------------------------------------
# Validation-only endpoint for unique_coda experiment
# ---------------------------------------------------------------------------

@app.post("/validate-chain")
def validate_chain_endpoint(request: dict):
    return validate_zcap_chain(
        request.get("zcap_chain", []),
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
# TEST ONLY: post-issuance revocation propagation overlay for unique_coda-B2
# ---------------------------------------------------------------------------

@app.post("/revoke-with-propagation-test-only")
def revoke_with_propagation_test_only(request: dict):
    """
    Experiment-only parity overlay.

    Preserves native ZCAP-LD-style delegation revocation while additionally
    invalidating all previously realized capabilities anchored under the
    same ZCAP delegation-chain hash.

    This endpoint is not part of the native baseline profile.
    """
    total_start = now_ms()

    capability_id_value = request.get("capability_id")
    chain = request.get("zcap_chain", [])
    reason = request.get(
        "reason",
        "ancestor delegation revoked"
    )

    if not capability_id_value:
        return {
            "revoked": False,
            "reason": "capability_id is required"
        }

    if not chain:
        return {
            "revoked": False,
            "reason": "zcap_chain is required"
        }

    chain_ids = [
        envelope.get("capability_id")
        for envelope in chain
    ]

    if any(value is None for value in chain_ids):
        return {
            "revoked": False,
            "reason": "ZCAP chain contains a missing capability_id"
        }

    if capability_id_value not in chain_ids:
        return {
            "revoked": False,
            "reason":
                "Revoked capability_id is not present in supplied ZCAP chain"
        }

    # Use exactly the same chain-hash construction as capability realization.
    chain_hash = hashlib.sha256(
        canonical_json(chain_ids)
    ).hexdigest()

    # Preserve the baseline's native delegation-revocation state.
    revoked_capabilities.add(capability_id_value)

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
            "capability_id": capability_id_value,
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
        "capability_id": capability_id_value,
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
