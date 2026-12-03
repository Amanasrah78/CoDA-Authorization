import base64
import hashlib
import json
import time
import uuid

import jwt
from fastapi import FastAPI
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519


app = FastAPI(title="ZCAP-LD-Style Delegation Baseline")


# ---------------------------------------------------------------------------
# Identities and keys
# ---------------------------------------------------------------------------

ROOT_CONTROLLER = "did:factoryA:DAMA"
TWIN_AGENT_DID = "did:factoryA:TwinAgent"
VENDOR_AGENT_DID = "did:vendorB:VendorAgent"
VENDOR_B_DID = "did:vendorB:DAMB"

CAPABILITY_SECRET = "domain-b-permit-secret-key-32-bytes-minimum"

root_private_key = ed25519.Ed25519PrivateKey.generate()
root_public_key = root_private_key.public_key()

twin_private_key = ed25519.Ed25519PrivateKey.generate()
twin_public_key = twin_private_key.public_key()

PUBLIC_KEYS = {
    ROOT_CONTROLLER: root_public_key,
    TWIN_AGENT_DID: twin_public_key,
}

PRIVATE_KEYS = {
    ROOT_CONTROLLER: root_private_key,
    TWIN_AGENT_DID: twin_private_key,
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

    total_time_ms = now_ms() - total_start

    return {
        "issued": True,
        "mechanism": "zcap_ld_style",
        "capability": capability,
        "signed_capability": signed_capability,
        "zcap_validation": chain_result,
        "timing_ms": {
            "zcap_validation": round(
                validation_time_ms, 3
            ),
            "context_evaluation": round(
                context_time_ms, 3
            ),
            "capability_realization": round(
                capability_realization_time_ms, 3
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