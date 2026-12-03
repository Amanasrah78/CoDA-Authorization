import os
import time
import uuid
import json
import base64
import hashlib
import requests
import jwt
import statistics
from math import sqrt
from fastapi import FastAPI
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

app = FastAPI()

DOMAIN_NAME = os.getenv("DOMAIN_NAME", "VendorB")
DOMAIN_ROLE = os.getenv("DOMAIN_ROLE", "relying_domain")
DAM_DID = os.getenv("DAM_DID", "did:vendorB:DAMB")
AGENT_DID = os.getenv("AGENT_DID", "did:vendorB:VendorAgent")


@app.get("/domain-info")
def domain_info():
    return {
        "domain_name": DOMAIN_NAME,
        "domain_role": DOMAIN_ROLE,
        "dam_did": DAM_DID,
        "agent_did": AGENT_DID
    }



OPA_URL = os.getenv("OPA_URL")
FACTORY_A_VERIFY_URL = os.getenv("FACTORY_A_VERIFY_URL")
LOGISTICS_C_VERIFY_URL = os.getenv("LOGISTICS_C_VERIFY_URL")
LOGISTICS_C_VC_URL = os.getenv("LOGISTICS_C_VC_URL")
LEDGER_URL = os.getenv("LEDGER_URL")
SECRET_KEY = ("domain-b-permit-secret-key-32-bytes-minimum")
FACTORY_A_DID_URL = os.getenv("FACTORY_A_DID_URL", "http://factory-a:8000/did")

pipeline_cod_validation_ms = []
pipeline_opa_policy_ms = []
pipeline_capability_realization_ms = []
pipeline_ledger_anchoring_ms = []
pipeline_total_authorization_ms = []

def now_ms():
    return time.perf_counter() * 1000

def summarize_latency_ms(values):
    if not values:
        return {
            "mean": 0.0,
            "median": 0.0,
            "std": 0.0,
            "min": 0.0,
            "max": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "ci95": 0.0,
        }

    mean = statistics.mean(values)
    median = statistics.median(values)
    std = statistics.stdev(values) if len(values) > 1 else 0.0
    ci95 = 1.96 * std / sqrt(len(values)) if len(values) > 1 else 0.0

    ordered = sorted(values)

    def percentile(p):
        if len(ordered) == 1:
            return ordered[0]

        k = (len(ordered) - 1) * p
        f = int(k)
        c = min(f + 1, len(ordered) - 1)

        if f == c:
            return ordered[f]

        return ordered[f] + (ordered[c] - ordered[f]) * (k - f)

    return {
        "mean": round(mean, 3),
        "median": round(median, 3),
        "std": round(std, 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3),
        "p95": round(percentile(0.95), 3),
        "p99": round(percentile(0.99), 3),
        "ci95": round(ci95, 3),
    }

def canonical_json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()

def sha256_hex(data):
    return hashlib.sha256(canonical_json(data)).hexdigest()

def cod_digest(cod):
    digest = hashlib.sha256()

    for step in cod:
        dc = step.get("delegation_credential", {})
        digest.update(canonical_json(dc))

    return digest.hexdigest()

_factory_a_did_cache = None
_factory_a_public_key_cache = None


def resolve_factory_a_did():

    global _factory_a_did_cache
    global _factory_a_public_key_cache

    if (
        _factory_a_did_cache is not None
        and _factory_a_public_key_cache is not None
    ):
        return (
            _factory_a_did_cache,
            _factory_a_public_key_cache
        )

    response = requests.get(
        FACTORY_A_DID_URL,
        timeout=5
    ).json()

    public_key_pem = response["verification_method"]["public_key_pem"]

    public_key = serialization.load_pem_public_key(
        public_key_pem.encode()
    )

    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise ValueError("Resolved FactoryA key is not Ed25519")

    _factory_a_did_cache = response
    _factory_a_public_key_cache = public_key

    return response, public_key


def generate_candidate_plans(risk, threat_level, urgency):
    plans = [
        {"name": "minimal", "required_evidence": ["credential"], "ttl": 3600, "cost": 1, "security_strength": 1},
        {"name": "balanced", "required_evidence": ["credential", "attestation"], "ttl": 900, "cost": 2, "security_strength": 2},
        {"name": "strict", "required_evidence": ["credential", "attestation", "mfa"], "ttl": 120, "cost": 3, "security_strength": 3},
    ]

    if risk == "low":
        candidate_plans = plans
    elif risk == "medium":
        candidate_plans = plans[1:]
    else:
        candidate_plans = [plans[2]]

    if threat_level == "high":
        candidate_plans = [p for p in candidate_plans if p["security_strength"] >= 3]

    if urgency == "emergency" and threat_level != "high":
        candidate_plans = sorted(candidate_plans, key=lambda p: p["cost"])

    return candidate_plans


def ask_identity_domain(url, user):
    try:
        return requests.post(url, json={"user": user}, timeout=5).json()
    except requests.exceptions.RequestException:
        return {"verified": False, "reason": "Identity domain unavailable"}


def request_delegation_vc(user, resource, action):
    try:
        return requests.post(
            LOGISTICS_C_VC_URL,
            json={
                "user": user,
                "resource": resource,
                "action": action,
                "audience": "domain-b"
            },
            timeout=5
        ).json()
    except requests.exceptions.RequestException:
        return {
            "issued": False,
            "reason": "Domain C VC service unavailable"
        }


def resolve_domain_c_did():
    did_url = LOGISTICS_C_VC_URL.replace("/issue-vc", "/did")

    response = requests.get(
        did_url,
        timeout=5
    ).json()

    public_key_pem = response["verification_method"]["public_key_pem"]

    public_key = serialization.load_pem_public_key(
        public_key_pem.encode()
    )

    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise ValueError("Resolved key is not an Ed25519 public key")

    return response, public_key


def verify_delegation_vc(vc_envelope, user, resource, action):
    try:
        vc = vc_envelope.get("vc", {})
        proof = vc_envelope.get("proof", {})

        did_document, public_key = resolve_domain_c_did()

        expected_vm = did_document["id"] + "#key-1"

        if proof.get("verificationMethod") != expected_vm:
            return {
                "valid": False,
                "reason": "Verification method does not match DID document"
            }

        signature = base64.b64decode(proof.get("signature_b64", ""))
        vc_bytes = canonical_json(vc)

        public_key.verify(signature, vc_bytes)

        now = int(time.time())
        subject = vc.get("credentialSubject", {})
        scope = subject.get("delegated_scope", {})

        valid = (
            vc.get("issuer") == "did:example:domain-c"
            and subject.get("user") == user
            and scope.get("resource") == resource
            and action in scope.get("actions", [])
            and scope.get("audience") == "domain-b"
            and scope.get("delegation_depth") == 1
            and vc.get("iat", 0) <= now <= vc.get("exp", 0)
        )

        return {
            "valid": valid,
            "vc": vc,
            "proof": {
                "cryptosuite": proof.get("cryptosuite"),
                "verificationMethod": proof.get("verificationMethod")
            },
            "did_document": {
                "id": did_document.get("id"),
                "verification_method": did_document.get("verification_method", {}).get("id")
            }
        }

    except InvalidSignature:
        return {
            "valid": False,
            "reason": "Invalid VC signature"
        }

    except Exception as e:
        return {
            "valid": False,
            "reason": f"VC verification error: {str(e)}"
        }


@app.post("/validate-delegation")
def validate_delegation(request: dict):
    try:
        dc = request.get("delegation_credential", {})
        proof = request.get("proof", {})

        did_document, public_key = resolve_factory_a_did()

        expected_vm = did_document["id"] + "#key-1"

        if proof.get("verificationMethod") != expected_vm:
            return {
                "valid": False,
                "reason": "Verification method does not match FactoryA DID document"
            }

        signature = base64.b64decode(proof.get("signature_b64", ""))
        public_key.verify(signature, canonical_json(dc))

        now = int(time.time())
        constraints = dc.get("constraints", {})


        allowed_issuers = [
            "did:factoryA:DAMA",
            "did:factoryA:TwinAgent",
            "did:vendorB:DAMB",
            "did:vendorB:VendorAgent",
            *[f"did:test:Agent{i}" for i in range(2, 11)]
        ]

        if dc.get("issuer") not in allowed_issuers:
            return {
                "valid": False,
                "reason": "Unexpected issuer",
                "issuer": dc.get("issuer")
            }

        allowed_delegators = [
            "did:factoryA:DAMA",
            "did:factoryA:TwinAgent",
            "did:vendorB:DAMB",
            "did:vendorB:VendorAgent",
            *[f"did:test:Agent{i}" for i in range(2, 11)]
        ]

        if dc.get("from") not in allowed_delegators:
            return {
                "valid": False,
                "reason": "Unexpected delegator",
                "delegator": dc.get("from")
            }


        if dc.get("status") != "active":
            return {
                "valid": False,
                "reason": "Delegation credential is not active"
            }

        if not (constraints.get("valid_from", 0) <= now <= constraints.get("valid_until", 0)):
            return {
                "valid": False,
                "reason": "Delegation credential is expired or not yet valid"
            }

        if constraints.get("max_depth", 0) < 0:
            return {
                "valid": False,
                "reason": "Invalid delegation depth"
            }

        return {
            "valid": True,
            "delegation_id": dc.get("delegation_id"),
            "issuer": dc.get("issuer"),
            "delegator": dc.get("from"),
            "delegatee": dc.get("to"),
            "scope": dc.get("scope"),
            "constraints": constraints
        }

    except InvalidSignature:
        return {
            "valid": False,
            "reason": "Invalid delegation credential signature"
        }

    except Exception as e:
        return {
            "valid": False,
            "reason": f"Delegation validation error: {str(e)}"
        }
@app.post("/access-request")
def access_request(request: dict):
    total_start = now_ms()

    user = request.get("user")
    resource = request.get("resource")
    action = request.get("action")
    risk = request.get("risk", "low")
    threat_level = request.get("threat_level", "low")
    urgency = request.get("urgency", "normal")
    context = request.get("context", {})

    planning_start = now_ms()
    candidate_plans = generate_candidate_plans(risk, threat_level, urgency)
    planning_time_ms = now_ms() - planning_start

    identity_start = now_ms()
    identity_result = ask_identity_domain(FACTORY_A_VERIFY_URL, user)
    contacted_domain = "domain-a"

    if not identity_result.get("verified", False):
        identity_result = ask_identity_domain(LOGISTICS_C_VERIFY_URL, user)
        contacted_domain = "domain-c"

    identity_time_ms = now_ms() - identity_start

    if not identity_result.get("verified", False):
        return {
            "decision": "deny",
            "reason": "No trusted domain could verify the user",
            "candidate_plans": candidate_plans,
            "timing_ms": {
                "planning": round(planning_time_ms, 3),
                "identity_verification": round(identity_time_ms, 3),
                "total": round(now_ms() - total_start, 3),
            },
        }

    vc_start = now_ms()
    vc_envelope = None
    vc_verification = {
        "required": False,
        "valid": None,
        "reason": "No delegation VC required for this identity domain"
    }

    if identity_result.get("evidence", {}).get("domain") == "domain-c":
        vc_response = request_delegation_vc(user, resource, action)

        if not vc_response.get("issued", False):
            return {
                "decision": "deny",
                "reason": "Delegation VC could not be issued",
                "vc_response": vc_response,
                "timing_ms": {
                    "planning": round(planning_time_ms, 3),
                    "identity_verification": round(identity_time_ms, 3),
                    "vc_processing": round(now_ms() - vc_start, 3),
                    "total": round(now_ms() - total_start, 3),
                },
            }

        vc_envelope = vc_response.get("vc_envelope")

        vc_verification = verify_delegation_vc(
            vc_envelope,
            user,
            resource,
            action
        )
        vc_verification["required"] = True

        if not vc_verification.get("valid", False):
            return {
                "decision": "deny",
                "reason": "Delegation VC verification failed",
                "vc_verification": vc_verification,
                "timing_ms": {
                    "planning": round(planning_time_ms, 3),
                    "identity_verification": round(identity_time_ms, 3),
                    "vc_processing": round(now_ms() - vc_start, 3),
                    "total": round(now_ms() - total_start, 3),
                },
            }

    vc_time_ms = now_ms() - vc_start

    opa_start = now_ms()
    evaluated_plans = []
    selected_plan = None

    for plan in candidate_plans:
        opa_input = {
            "input": {
                "user": user,
                "resource": resource,
                "action": action,
                "identity_evidence": identity_result.get("evidence"),
                "delegation_vc_valid": vc_verification.get("valid"),
                "delegation_vc_required": vc_verification.get("required"),
                "strategy": plan,
            }
        }

        allowed = requests.post(
            OPA_URL,
            json=opa_input,
            timeout=5
        ).json().get("result", False)

        evaluated_plans.append({
            "plan": plan,
            "allowed": allowed
        })

        if allowed and selected_plan is None:
            selected_plan = plan

    opa_time_ms = now_ms() - opa_start

    if selected_plan is None:
        return {
            "decision": "deny",
            "reason": "No candidate plan satisfied OPA policy",
            "candidate_plans": evaluated_plans,
            "delegation_vc_valid": vc_verification,
            "timing_ms": {
                "planning": round(planning_time_ms, 3),
                "identity_verification": round(identity_time_ms, 3),
                "vc_processing": round(vc_time_ms, 3),
                "opa_plan_evaluation": round(opa_time_ms, 3),
                "total": round(now_ms() - total_start, 3),
            },
        }

    strategy = selected_plan

    issue_start = now_ms()
    now = int(time.time())
    permit_id = str(uuid.uuid4())

    permit = {
        "permit_id": permit_id,
        "issuer": "domain-b",
        "subject": user,
        "source_domain": identity_result["evidence"]["domain"],
        "role": identity_result["evidence"]["role"],
        "resource": resource,
        "action": action,
        "risk": risk,
        "threat_level": threat_level,
        "urgency": urgency,
        "strategy": strategy,
        "delegation_vc_required": vc_verification.get("required"),
        "delegation_vc_valid": vc_verification.get("valid"),
        "iat": now,
        "exp": now + strategy["ttl"],
    }

    signed_permit = jwt.encode(permit, SECRET_KEY, algorithm="HS256")
    permit_hash = hashlib.sha256(signed_permit.encode()).hexdigest()
    issue_time_ms = now_ms() - issue_start

    ledger_start = now_ms()
    ledger_response = requests.post(
        f"{LEDGER_URL}/anchor",
        json={
            "permit_id": permit_id,
            "permit_hash": permit_hash,
            "issuer": "domain-b",
        },
        timeout=5,
    ).json()
    ledger_time_ms = now_ms() - ledger_start

    return {
        "decision": "allow",
        "identity_result": identity_result,
        "contacted_domain": contacted_domain,
        "context": {
            "risk": risk,
            "threat_level": threat_level,
            "urgency": urgency,
        },
        "candidate_plans": evaluated_plans,
        "selected_plan": strategy,
        "delegation_vc_valid": vc_verification,
        "vc_envelope": vc_envelope,
        "permit": permit,
        "signed_permit": signed_permit,
        "ledger_record": ledger_response,
        "timing_ms": {
            "planning": round(planning_time_ms, 3),
            "identity_verification": round(identity_time_ms, 3),
            "vc_processing": round(vc_time_ms, 3),
            "opa_plan_evaluation": round(opa_time_ms, 3),
            "permit_issue": round(issue_time_ms, 3),
            "ledger_anchor": round(ledger_time_ms, 3),
            "total": round(now_ms() - total_start, 3),
        },
    }


@app.post("/verify-permit")
def verify_permit(request: dict):
    total_start = now_ms()
    signed_permit = request.get("signed_permit")

    try:
        decode_start = now_ms()
        decoded_permit = jwt.decode(
            signed_permit,
            SECRET_KEY,
            algorithms=["HS256"]
        )
        decode_time_ms = now_ms() - decode_start

        permit_id = decoded_permit.get("permit_id")

        ledger_start = now_ms()
        ledger_status = requests.post(
            f"{LEDGER_URL}/status",
            json={"permit_id": permit_id},
            timeout=5
        ).json()
        ledger_time_ms = now_ms() - ledger_start

        if not ledger_status.get("found", False):
            return {
                "valid": False,
                "reason": "Permit is not anchored in ledger",
                "permit_id": permit_id,
                "timing_ms": {
                    "jwt_decode": round(decode_time_ms, 3),
                    "ledger_status": round(ledger_time_ms, 3),
                    "total": round(now_ms() - total_start, 3),
                },
            }

        if ledger_status["record"]["status"] == "revoked":
            return {
                "valid": False,
                "reason": "Permit has been revoked",
                "permit_id": permit_id,
                "ledger_record": ledger_status["record"],
                "timing_ms": {
                    "jwt_decode": round(decode_time_ms, 3),
                    "ledger_status": round(ledger_time_ms, 3),
                    "total": round(now_ms() - total_start, 3),
                },
            }

        hash_start = now_ms()
        computed_hash = hashlib.sha256(signed_permit.encode()).hexdigest()
        stored_hash = ledger_status["record"].get("permit_hash")
        hash_time_ms = now_ms() - hash_start

        if computed_hash != stored_hash:
            return {
                "valid": False,
                "reason": "Permit hash does not match ledger record",
                "permit_id": permit_id,
                "computed_hash": computed_hash,
                "stored_hash": stored_hash,
                "timing_ms": {
                    "jwt_decode": round(decode_time_ms, 3),
                    "ledger_status": round(ledger_time_ms, 3),
                    "hash_check": round(hash_time_ms, 3),
                    "total": round(now_ms() - total_start, 3),
                },
            }

        return {
            "valid": True,
            "permit": decoded_permit,
            "ledger_record": ledger_status["record"],
            "timing_ms": {
                "jwt_decode": round(decode_time_ms, 3),
                "ledger_status": round(ledger_time_ms, 3),
                "hash_check": round(hash_time_ms, 3),
                "total": round(now_ms() - total_start, 3),
            },
        }

    except jwt.ExpiredSignatureError:
        return {
            "valid": False,
            "reason": "Permit expired",
            "timing_ms": {"total": round(now_ms() - total_start, 3)},
        }

    except jwt.InvalidTokenError:
        return {
            "valid": False,
            "reason": "Invalid permit signature",
            "timing_ms": {"total": round(now_ms() - total_start, 3)},
        }


@app.post("/revoke-permit")
def revoke_permit(request: dict):
    total_start = now_ms()
    permit_id = request.get("permit_id")

    if not permit_id:
        return {
            "revoked": False,
            "reason": "permit_id is required",
            "timing_ms": {"total": round(now_ms() - total_start, 3)},
        }

    ledger_start = now_ms()
    ledger_response = requests.post(
        f"{LEDGER_URL}/revoke",
        json={"permit_id": permit_id},
        timeout=5
    ).json()
    ledger_time_ms = now_ms() - ledger_start

    ledger_response["timing_ms"] = {
        "ledger_revoke": round(ledger_time_ms, 3),
        "total": round(now_ms() - total_start, 3),
    }

    return ledger_response

def resource_subset(child_resources, parent_resources):
    for child in child_resources:
        allowed = False

        for parent in parent_resources:
            if parent.endswith("/*"):
                prefix = parent[:-2]
                if child.startswith(prefix):
                    allowed = True
            elif child == parent:
                allowed = True

        if not allowed:
            return False

    return True


def scope_subset(child_scope, parent_scope):
    child_actions = set(child_scope.get("actions", []))
    parent_actions = set(parent_scope.get("actions", []))

    if not child_actions.issubset(parent_actions):
        return False

    child_resources = child_scope.get("resources", [])
    parent_resources = parent_scope.get("resources", [])

    return resource_subset(child_resources, parent_resources)


@app.post("/validate-cod")
def validate_cod(request: dict):
    cod = request.get("chain_of_delegation", [])

    if not cod:
        return {
            "valid": False,
            "reason": "Chain of Delegation is empty"
        }

    first_dc = cod[0].get("delegation_credential", {})
    original_max_depth = first_dc.get("constraints", {}).get("max_depth", 0)

    if len(cod) - 1 > original_max_depth:
        return {
            "valid": False,
            "reason": "Chain length exceeds maximum delegation depth",
            "chain_length": len(cod),
            "max_depth": original_max_depth
        }

    validated_steps = []

    for i, step in enumerate(cod):
        result = validate_delegation(step)

        if not result.get("valid", False):
            return {
                "valid": False,
                "reason": "Invalid delegation step",
                "failed_step_index": i,
                "failed_step": step.get("delegation_credential", {}).get("delegation_id"),
                "details": result
            }

        validated_steps.append(result)

        if i > 0:
            previous_dc = cod[i - 1].get("delegation_credential", {})
            current_dc = cod[i].get("delegation_credential", {})

            if previous_dc.get("to") != current_dc.get("from"):
                return {
                    "valid": False,
                    "reason": "Delegation continuity violation",
                    "previous_to": previous_dc.get("to"),
                    "current_from": current_dc.get("from")
                }

            expected_parent_id = previous_dc.get("delegation_id")
            actual_parent_id = current_dc.get("parent_delegation_id")

            if actual_parent_id != expected_parent_id:
                return {
                    "valid": False,
                    "reason": "Parent delegation reference mismatch",
                    "expected_parent_delegation_id": expected_parent_id,
                    "actual_parent_delegation_id": actual_parent_id
                }

            if not scope_subset(
                current_dc.get("scope", {}),
                previous_dc.get("scope", {})
            ):
                return {
                    "valid": False,
                    "reason": "Scope expansion violation",
                    "previous_scope": previous_dc.get("scope"),
                    "current_scope": current_dc.get("scope")
                }

            previous_depth = previous_dc.get("constraints", {}).get("max_depth", 0)
            current_depth = current_dc.get("constraints", {}).get("max_depth", 0)

            if current_depth != previous_depth - 1:
                return {
                    "valid": False,
                    "reason": "Invalid delegation depth transition",
                    "previous_depth": previous_depth,
                    "current_depth": current_depth
                }

            if not scope_subset(current_dc.get("scope", {}), previous_dc.get("scope", {})):
                return {
                    "valid": False,
                    "reason": "Scope expansion violation",
                    "previous_scope": previous_dc.get("scope"),
                    "current_scope": current_dc.get("scope")
                }

            previous_depth = previous_dc.get("constraints", {}).get("max_depth", 0)
            current_depth = current_dc.get("constraints", {}).get("max_depth", 0)

            if current_depth != previous_depth - 1:
                return {
                    "valid": False,
                    "reason": "Invalid delegation depth transition",
                    "previous_depth": previous_depth,
                    "current_depth": current_depth
                }

    effective_scope = cod[-1]["delegation_credential"]["scope"]

    return {
        "valid": True,
        "chain_length": len(cod),
        "max_depth": original_max_depth,
        "validated_steps": validated_steps,
        "effective_scope": effective_scope
    }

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

@app.post("/issue-capability-from-cod")
def issue_capability_from_cod(request: dict):
    total_start = now_ms()

    cod = request.get("chain_of_delegation", [])
    resource = request.get("resource")
    action = request.get("action")
    context = request.get("context", {})

    if not resource or not action:
        return {
            "issued": False,
            "reason": "resource and action are required"
        }

    cod_start = now_ms()
    cod_result = validate_cod({
        "chain_of_delegation": cod,
        "max_depth": request.get("max_depth", 3)
    })
    cod_validation_time_ms = now_ms() - cod_start

    if not cod_result.get("valid", False):
        return {
            "issued": False,
            "reason": "Invalid Chain of Delegation",
            "cod_validation": cod_result,
            "timing_ms": {
                "cod_validation": round(cod_validation_time_ms, 3),
                "total": round(now_ms() - total_start, 3)
            }
        }

    # ------------------------------------------------------
    # Persistent delegation-revocation check
    # ------------------------------------------------------
    delegation_ids = [
        step.get("delegation_id")
        for step in cod_result.get("validated_steps", [])
        if step.get("delegation_id")
    ]

    delegation_status_start = now_ms()

    try:
        delegation_status = requests.post(
            f"{LEDGER_URL}/delegation-status",
            json={"delegation_ids": delegation_ids},
            timeout=5
        ).json()

    except Exception as e:
        return {
            "issued": False,
            "reason": "Delegation revocation status check failed",
            "details": str(e),
            "timing_ms": {
                "cod_validation": round(
                    cod_validation_time_ms, 3
                ),
                "total": round(
                    now_ms() - total_start, 3
                )
            }
        }

    delegation_status_time_ms = (
        now_ms() - delegation_status_start
    )

    if delegation_status.get("revoked", False):
        return {
            "issued": False,
            "reason":
                "Chain of Delegation contains revoked delegation",
            "revoked_delegation_ids":
                delegation_status.get(
                    "revoked_delegation_ids", []
                ),
            "revocation_records":
                delegation_status.get(
                    "revocation_records", {}
                ),
            "timing_ms": {
                "cod_validation": round(
                    cod_validation_time_ms, 3
                ),
                "revocation_status": round(
                    delegation_status_time_ms, 3
                ),
                "total": round(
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
                "cod_validation": round(cod_validation_time_ms, 3),
                "context_evaluation": round(context_time_ms, 3),
                "total": round(now_ms() - total_start, 3)
            }
        }
    opa_start = now_ms()

    opa_input = {
        "input": {
            "cod_valid": True,
            "delegation_valid": True,
            "subject": request.get("subject"),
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

    except Exception as e:
        return {
            "issued": False,
            "reason": "Relying-domain policy evaluation failed",
            "details": str(e),
            "timing_ms": {
                "cod_validation": round(cod_validation_time_ms, 3),
                "context_evaluation": round(context_time_ms, 3),
                "total": round(now_ms() - total_start, 3)
            }
        }

    opa_time_ms = now_ms() - opa_start

    if not opa_allowed:
        return {
            "issued": False,
            "reason": "Relying-domain policy denied request",
            "timing_ms": {
                "cod_validation": round(cod_validation_time_ms, 3),
                "context_evaluation": round(context_time_ms, 3),
                "opa_policy": round(opa_time_ms, 3),
                "total": round(now_ms() - total_start, 3)
            }
        }

    cap_start = now_ms()

    effective_scope = cod_result.get("effective_scope", {})
    allowed_resources = effective_scope.get("resources", [])
    allowed_actions = effective_scope.get("actions", [])

    action_allowed = action in allowed_actions

    resource_allowed = False
    for allowed_resource in allowed_resources:
        if allowed_resource.endswith("/*"):
            prefix = allowed_resource[:-2]
            if resource.startswith(prefix):
                resource_allowed = True
        elif resource == allowed_resource:
            resource_allowed = True

    if not action_allowed:
        return {
            "issued": False,
            "reason": "Requested action is outside effective delegated scope",
            "requested_action": action,
            "allowed_actions": allowed_actions,
            "timing_ms": {
                "cod_validation": round(cod_validation_time_ms, 3),
                "total": round(now_ms() - total_start, 3)
            }
        }

    if not resource_allowed:
        return {
            "issued": False,
            "reason": "Requested resource is outside effective delegated scope",
            "requested_resource": resource,
            "allowed_resources": allowed_resources,
            "timing_ms": {
                "cod_validation": round(cod_validation_time_ms, 3),
                "total": round(now_ms() - total_start, 3)
            }
        }

    now = int(time.time())
    cap_id = "cap-" + str(uuid.uuid4())
    cod_hash = cod_digest(cod)

    last_dc = cod[-1]["delegation_credential"]
    subject = last_dc.get("to")

    valid_until_values = [
        step["delegation_credential"]["constraints"]["valid_until"]
        for step in cod
    ]

    cap_ttl_limit = min(valid_until_values)
    expires_at = min(now + 300, cap_ttl_limit)

    capability = {
        "type": ["CapabilityPermit"],
        "capability_id": cap_id,
        "issuer": DAM_DID,
        "subject": subject,
        "resource": resource,
        "action": action,
        "scope_eff": effective_scope,
        "context": context,
        "cod_hash": cod_hash,
        "delegation_ids": delegation_ids,
        "nonce": str(uuid.uuid4()),
        "iat": now,
        "exp": expires_at
    }

    signed_capability = jwt.encode(
        capability,
        SECRET_KEY,
        algorithm="HS256"
    )

    capability_hash = hashlib.sha256(
        signed_capability.encode()
    ).hexdigest()

    capability_realization_time_ms = now_ms() - cap_start

    ledger_start = now_ms()
    ledger_response = requests.post(
        f"{LEDGER_URL}/anchor",
        json={
            "permit_id": cap_id,
            "permit_hash": capability_hash,
            "issuer": DAM_DID,
            "type": "CapabilityPermit",
            "cod_hash": cod_hash,
            "delegation_ids": delegation_ids
        },
        timeout=5
    ).json()
    ledger_anchoring_time_ms = now_ms() - ledger_start

    total_time_ms = now_ms() - total_start

    pipeline_cod_validation_ms.append(cod_validation_time_ms)
    pipeline_opa_policy_ms.append(opa_time_ms)
    pipeline_capability_realization_ms.append(capability_realization_time_ms)
    pipeline_ledger_anchoring_ms.append(ledger_anchoring_time_ms)
    pipeline_total_authorization_ms.append(total_time_ms)

    return {
        "issued": True,
        "capability": capability,
        "signed_capability": signed_capability,
        "cod_validation": cod_result,
        "ledger_record": ledger_response,
        "timing_ms": {
            "cod_validation": round(cod_validation_time_ms, 3),
            "context_evaluation": round(context_time_ms, 3),
            "opa_policy": round(opa_time_ms, 3),
            "capability_realization": round(capability_realization_time_ms, 3),
            "ledger_anchoring": round(ledger_anchoring_time_ms, 3),
            "total": round(total_time_ms, 3)
        }
    }

@app.get("/pipeline-stats")
def pipeline_stats():
    return {
        "cod_validation": summarize_latency_ms(pipeline_cod_validation_ms),
        "opa_policy": summarize_latency_ms(pipeline_opa_policy_ms),
        "capability_realization": summarize_latency_ms(
            pipeline_capability_realization_ms
        ),
        "ledger_anchoring": summarize_latency_ms(
            pipeline_ledger_anchoring_ms
        ),
        "total_authorization_realization": summarize_latency_ms(
            pipeline_total_authorization_ms
        ),
        "samples": {
            "cod_validation": len(pipeline_cod_validation_ms),
            "opa_policy": len(pipeline_opa_policy_ms),
            "capability_realization": len(
                pipeline_capability_realization_ms
            ),
            "ledger_anchoring": len(pipeline_ledger_anchoring_ms),
            "total_authorization_realization": len(
                pipeline_total_authorization_ms
            ),
        }
    }

@app.post("/verify-capability")
def verify_capability(request: dict):
    total_start = now_ms()
    signed_capability = request.get("signed_capability")

    if not signed_capability:
        return {
            "valid": False,
            "reason": "signed_capability is required",
            "timing_ms": {"total": round(now_ms() - total_start, 3)}
        }

    try:
        decode_start = now_ms()
        decoded_capability = jwt.decode(
            signed_capability,
            SECRET_KEY,
            algorithms=["HS256"]
        )
        decode_time_ms = now_ms() - decode_start

        capability_id = decoded_capability.get("capability_id")

        ledger_start = now_ms()
        ledger_status = requests.post(
            f"{LEDGER_URL}/status",
            json={"permit_id": capability_id},
            timeout=5
        ).json()
        ledger_time_ms = now_ms() - ledger_start

        if not ledger_status.get("found", False):
            return {
                "valid": False,
                "reason": "Capability is not anchored in ledger",
                "capability_id": capability_id,
                "timing_ms": {
                    "jwt_decode": round(decode_time_ms, 3),
                    "ledger_status": round(ledger_time_ms, 3),
                    "total": round(now_ms() - total_start, 3)
                }
            }

        if ledger_status["record"].get("status") == "revoked":
            return {
                "valid": False,
                "reason": "Capability has been revoked",
                "capability_id": capability_id,
                "ledger_record": ledger_status["record"],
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
        stored_hash = ledger_status["record"].get("permit_hash")
        hash_time_ms = now_ms() - hash_start

        if computed_hash != stored_hash:
            return {
                "valid": False,
                "reason": "Capability hash does not match ledger record",
                "capability_id": capability_id,
                "computed_hash": computed_hash,
                "stored_hash": stored_hash,
                "timing_ms": {
                    "jwt_decode": round(decode_time_ms, 3),
                    "ledger_status": round(ledger_time_ms, 3),
                    "hash_check": round(hash_time_ms, 3),
                    "total": round(now_ms() - total_start, 3)
                }
            }

        return {
            "valid": True,
            "capability": decoded_capability,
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
            "reason": "Capability expired",
            "timing_ms": {"total": round(now_ms() - total_start, 3)}
        }

    except jwt.InvalidTokenError:
        return {
            "valid": False,
            "reason": "Invalid capability signature",
            "timing_ms": {"total": round(now_ms() - total_start, 3)}
        }

@app.post("/revoke-delegation")
def revoke_delegation(request: dict):
    total_start = now_ms()

    delegation_id = request.get("delegation_id")
    cod_hash = request.get("cod_hash")
    reason = request.get("reason", "delegation revoked")

    if not delegation_id:
        return {
            "revoked": False,
            "reason": "delegation_id is required"
        }

    if not cod_hash:
        return {
            "revoked": False,
            "reason": "cod_hash is required"
        }

    ledger_response = requests.post(
        f"{LEDGER_URL}/revoke-by-delegation-id",
        json={
            "delegation_id": delegation_id,
            "cod_hash": cod_hash,
            "reason": reason
        },
        timeout=5
    ).json()

    return {
        "revoked": True,
        "delegation_id": delegation_id,
        "cod_hash": cod_hash,
        "reason": reason,
        "capability_invalidation": ledger_response,
        "timing_ms": {
            "total": round(now_ms() - total_start, 3)
        }
    }
