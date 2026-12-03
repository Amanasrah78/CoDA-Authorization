import base64
import hashlib
import json
import time
import uuid

import jwt
from fastapi import FastAPI
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519


app = FastAPI(title="UCAN-Style Delegation Baseline")


# ---------------------------------------------------------------------------
# Identities and keys
# ---------------------------------------------------------------------------

FACTORY_A_DID = "did:factoryA:DAMA"
TWIN_AGENT_DID = "did:factoryA:TwinAgent"
VENDOR_AGENT_DID = "did:vendorB:VendorAgent"
VENDOR_B_DID = "did:vendorB:DAMB"

CAPABILITY_SECRET = "domain-b-permit-secret-key-32-bytes-minimum"

factory_private_key = ed25519.Ed25519PrivateKey.generate()
factory_public_key = factory_private_key.public_key()

twin_private_key = ed25519.Ed25519PrivateKey.generate()
twin_public_key = twin_private_key.public_key()

PUBLIC_KEYS = {
    FACTORY_A_DID: factory_public_key,
    TWIN_AGENT_DID: twin_public_key,
}

PRIVATE_KEYS = {
    FACTORY_A_DID: factory_private_key,
    TWIN_AGENT_DID: twin_private_key,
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

    total_time_ms = now_ms() - total_start

    return {
        "issued": True,
        "mechanism": "ucan_style",
        "capability": capability,
        "signed_capability": signed_capability,
        "ucan_validation": chain_result,
        "timing_ms": {
            "ucan_validation": round(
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