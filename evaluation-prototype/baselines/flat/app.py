import base64
import hashlib
import json
import time
import uuid

import jwt
from fastapi import FastAPI
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519


app = FastAPI(title="Flat Signed-Capability Baseline")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ISSUER_DID = "did:factoryA:DAMA"
SUBJECT_DID = "did:vendorB:VendorAgent"

# Same runtime-capability signing style used by the current CoDA prototype.
CAPABILITY_SECRET = "domain-b-permit-secret-key-32-bytes-minimum"

# Signing key for the flat authorization credential.
# Key generation occurs once at service startup and is outside benchmark timing.
credential_private_key = ed25519.Ed25519PrivateKey.generate()
credential_public_key = credential_private_key.public_key()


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


def sha256_hex(data):
    return hashlib.sha256(canonical_json(data)).hexdigest()


def resource_allowed(requested_resource, allowed_resources):
    for allowed_resource in allowed_resources:
        if allowed_resource.endswith("/*"):
            prefix = allowed_resource[:-2]
            if requested_resource.startswith(prefix):
                return True
        elif requested_resource == allowed_resource:
            return True

    return False


def context_satisfies(context):
    """
    Same industrial-state policy used in the revised CoDA experiment.
    """

    if context.get("asset") != "compressor_7":
        return False, "Unexpected asset"

    if context.get("state") != "maintenance":
        return False, "Asset is not in maintenance mode"

    if context.get("temperature", 999) >= 85:
        return False, "Temperature constraint violated"

    if context.get("productionMode") == "critical":
        return False, "Production-critical state is not permitted"

    return True, None


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {
        "status": "ok",
        "mechanism": "flat_signed_capability"
    }


# ---------------------------------------------------------------------------
# Flat credential issuance
#
# This operation is performed before the measured authorization request.
# It is therefore NOT part of online authorization latency.
# ---------------------------------------------------------------------------

@app.post("/issue-flat-credential")
def issue_flat_credential(request: dict):
    now = int(time.time())

    subject = request.get("subject", SUBJECT_DID)

    scope = request.get(
        "scope",
        {
            "resources": ["vendorB/diagnostics/*"],
            "actions": ["diagnose"]
        }
    )

    ttl = request.get("ttl", 900)

    credential = {
        "type": ["FlatAuthorizationCredential"],
        "credential_id": "flat-" + str(uuid.uuid4()),
        "issuer": ISSUER_DID,
        "subject": subject,
        "scope": scope,
        "constraints": {
            "valid_from": now,
            "valid_until": now + ttl
        },
        "status": "active",
        "iat": now
    }

    signature = credential_private_key.sign(
        canonical_json(credential)
    )

    return {
        "issued": True,
        "credential": credential,
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "Ed25519",
            "verificationMethod": ISSUER_DID + "#key-1",
            "signature_b64": base64.b64encode(signature).decode()
        }
    }


# ---------------------------------------------------------------------------
# Credential validation
# ---------------------------------------------------------------------------

def validate_flat_credential(envelope, resource, action):
    credential = envelope.get("credential", {})
    proof = envelope.get("proof", {})

    try:
        if proof.get("verificationMethod") != ISSUER_DID + "#key-1":
            return {
                "valid": False,
                "reason": "Unexpected verification method"
            }

        signature = base64.b64decode(
            proof.get("signature_b64", "")
        )

        credential_public_key.verify(
            signature,
            canonical_json(credential)
        )

    except InvalidSignature:
        return {
            "valid": False,
            "reason": "Invalid flat credential signature"
        }

    except Exception as exc:
        return {
            "valid": False,
            "reason": f"Credential verification error: {str(exc)}"
        }

    now = int(time.time())

    if credential.get("status") != "active":
        return {
            "valid": False,
            "reason": "Flat credential is not active"
        }

    constraints = credential.get("constraints", {})

    if not (
        constraints.get("valid_from", 0)
        <= now
        <= constraints.get("valid_until", 0)
    ):
        return {
            "valid": False,
            "reason": "Flat credential is expired or not yet valid"
        }

    scope = credential.get("scope", {})

    if action not in scope.get("actions", []):
        return {
            "valid": False,
            "reason": "Requested action is outside credential scope"
        }

    if not resource_allowed(
        resource,
        scope.get("resources", [])
    ):
        return {
            "valid": False,
            "reason": "Requested resource is outside credential scope"
        }

    return {
        "valid": True,
        "credential_id": credential.get("credential_id"),
        "issuer": credential.get("issuer"),
        "subject": credential.get("subject"),
        "scope": scope
    }


# ---------------------------------------------------------------------------
# Online authorization endpoint
#
# Benchmark timing boundary:
#
# credential validation
# + industrial-context evaluation
# + runtime capability realization
#
# No ledger/accountability write is included.
# ---------------------------------------------------------------------------

@app.post("/authorize-flat")
def authorize_flat(request: dict):
    total_start = now_ms()

    envelope = request.get("flat_credential", {})
    resource = request.get("resource")
    action = request.get("action")
    context = request.get("context", {})

    if not resource or not action:
        return {
            "issued": False,
            "reason": "resource and action are required"
        }

    # ------------------------------------------------------------------
    # 1. Flat credential validation
    # ------------------------------------------------------------------

    validation_start = now_ms()

    validation_result = validate_flat_credential(
        envelope,
        resource,
        action
    )

    validation_time_ms = now_ms() - validation_start

    if not validation_result.get("valid", False):
        return {
            "issued": False,
            "reason": "Invalid flat authorization credential",
            "credential_validation": validation_result,
            "timing_ms": {
                "credential_validation": round(
                    validation_time_ms, 3
                ),
                "total_online_authorization": round(
                    now_ms() - total_start, 3
                )
            }
        }

    # ------------------------------------------------------------------
    # 2. Industrial operational-context check
    # ------------------------------------------------------------------

    context_start = now_ms()

    context_ok, context_reason = context_satisfies(context)

    context_time_ms = now_ms() - context_start

    if not context_ok:
        return {
            "issued": False,
            "reason": "Operational context constraint violated",
            "details": context_reason,
            "timing_ms": {
                "credential_validation": round(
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

    # ------------------------------------------------------------------
    # 3. Runtime capability realization
    # ------------------------------------------------------------------

    cap_start = now_ms()

    now = int(time.time())

    credential = envelope["credential"]

    credential_hash = sha256_hex(credential)

    valid_until = credential[
        "constraints"
    ]["valid_until"]

    capability = {
        "type": ["CapabilityPermit"],
        "capability_id": "cap-flat-" + str(uuid.uuid4()),
        "issuer": "did:vendorB:DAMB",
        "subject": credential.get("subject"),
        "resource": resource,
        "action": action,
        "scope_eff": credential.get("scope"),
        "context": context,
        "credential_hash": credential_hash,
        "nonce": str(uuid.uuid4()),
        "iat": now,
        "exp": min(now + 300, valid_until)
    }

    signed_capability = jwt.encode(
        capability,
        CAPABILITY_SECRET,
        algorithm="HS256"
    )

    capability_realization_time_ms = now_ms() - cap_start

    total_time_ms = now_ms() - total_start

    return {
        "issued": True,
        "mechanism": "flat_signed_capability",
        "capability": capability,
        "signed_capability": signed_capability,
        "credential_validation": validation_result,
        "timing_ms": {
            "credential_validation": round(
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