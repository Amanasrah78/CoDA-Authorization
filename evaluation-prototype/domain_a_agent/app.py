import os
import time
import json
import base64
import uuid
from fastapi import FastAPI
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
app = FastAPI()

KEY_DIR = "/data/keys"
PRIVATE_KEY_PATH = f"{KEY_DIR}/factory_a_private.pem"
PUBLIC_KEY_PATH = f"{KEY_DIR}/factory_a_public.pem"


def load_or_create_keys():
    os.makedirs(KEY_DIR, exist_ok=True)

    if os.path.exists(PRIVATE_KEY_PATH):
        with open(PRIVATE_KEY_PATH, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=None
            )
    else:
        private_key = ed25519.Ed25519PrivateKey.generate()

        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        with open(PRIVATE_KEY_PATH, "wb") as f:
            f.write(private_key_pem)

    public_key = private_key.public_key()

    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(public_key_pem)

    return private_key, public_key_pem


private_key, public_key_pem = load_or_create_keys()


DOMAIN_NAME = os.getenv("DOMAIN_NAME", "FactoryA")
DOMAIN_ROLE = os.getenv("DOMAIN_ROLE", "issuing_domain")
DAM_DID = os.getenv("DAM_DID", "did:factoryA:DAMA")
AGENT_DID = os.getenv("AGENT_DID", "did:factoryA:TwinAgent")

@app.get("/domain-info")
def domain_info():
    return {
        "domain_name": DOMAIN_NAME,
        "domain_role": DOMAIN_ROLE,
        "dam_did": DAM_DID,
        "agent_did": AGENT_DID
    }


known_users = {
    "alice": {
        "domain": "domain-a",
        "role": "maintenance-engineer",
        "assurance": "basic"
    }
}


@app.post("/verify-user")
def verify_user(request: dict):
    user = request.get("user")

    if user not in known_users:
        return {
            "verified": False,
            "reason": "User is unknown to Domain A"
        }

    return {
        "verified": True,
        "user": user,
        "evidence": known_users[user]
    }

def canonical_json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()

@app.get("/did")
def did_document():
    return {
        "id": DAM_DID,
        "verification_method": {
            "id": DAM_DID + "#key-1",
            "type": "Ed25519VerificationKey2020",
            "public_key_pem": public_key_pem.decode()
        }
    }

@app.post("/issue-delegation")
def issue_delegation(request: dict):
    now = int(time.time())

    delegation = {
        "type": ["DelegationCredential"],
        "delegation_id": "dc-" + str(uuid.uuid4()),
        "issuer": DAM_DID,
        "from": DAM_DID,
        "to": request.get("delegatee_did", AGENT_DID),
        "scope": request.get("scope", {
            "resources": ["vendorB/diagnostics/*"],
            "actions": ["read-status", "diagnose"]
        }),
        "constraints": {
            "valid_from": now,
            "valid_until": now + request.get("ttl", 900),
            "max_depth": request.get("max_depth", 3),
            "context": request.get("context", "maintenance")
        },
        "status": "active",
        "iat": now
    }

    signature = private_key.sign(canonical_json(delegation))

    return {
        "issued": True,
        "delegation_credential": delegation,
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "Ed25519",
            "verificationMethod": DAM_DID + "#key-1",
            "signature_b64": base64.b64encode(signature).decode()
        }
    }

@app.post("/issue-second-hop-delegation")
def issue_second_hop_delegation(request: dict):
    now = int(time.time())

    parent_dc = request.get("parent_delegation_credential", {})
    requested_scope = request.get("scope", parent_dc.get("scope", {}))

    parent_constraints = parent_dc.get("constraints", {})
    parent_max_depth = parent_constraints.get("max_depth", 0)

    if parent_max_depth <= 0:
        return {
            "issued": False,
            "reason": "Parent delegation has no remaining delegation depth"
        }

    parent_actions = set(parent_dc.get("scope", {}).get("actions", []))
    requested_actions = set(requested_scope.get("actions", []))

    if not requested_actions.issubset(parent_actions):
        return {
            "issued": False,
            "reason": "Requested actions exceed parent delegated scope"
        }

    parent_resources = parent_dc.get("scope", {}).get("resources", [])
    requested_resources = requested_scope.get("resources", [])

    for r in requested_resources:
        allowed = False
        for pr in parent_resources:
            if pr.endswith("/*") and r.startswith(pr[:-2]):
                allowed = True
            elif r == pr:
                allowed = True

        if not allowed:
            return {
                "issued": False,
                "reason": "Requested resources exceed parent delegated scope",
                "resource": r
            }

    valid_until = min(
        now + request.get("ttl", 600),
        parent_constraints.get("valid_until", now)
    )

    delegation = {
        "type": ["DelegationCredential"],
        "delegation_id": "dc-" + str(uuid.uuid4()),
        "issuer": AGENT_DID,
        "from": AGENT_DID,
        "to": request.get("delegatee_did", "did:vendorB:VendorAgent"),
        "scope": requested_scope,
        "constraints": {
            "valid_from": now,
            "valid_until": valid_until,
            "max_depth": parent_max_depth - 1,
            "context": request.get("context", parent_constraints.get("context", "maintenance"))
        },
        "status": "active",
        "parent_delegation_id": parent_dc.get("delegation_id"),
        "iat": now
    }

    signature = private_key.sign(canonical_json(delegation))

    return {
        "issued": True,
        "delegation_credential": delegation,
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "Ed25519",
            "verificationMethod": DAM_DID + "#key-1",
            "signature_b64": base64.b64encode(signature).decode()
        }
    }

@app.post("/issue-third-hop-delegation")
def issue_third_hop_delegation(request: dict):
    now = int(time.time())

    parent_dc = request.get("parent_delegation_credential", {})
    requested_scope = request.get("scope", parent_dc.get("scope", {}))

    parent_constraints = parent_dc.get("constraints", {})
    parent_max_depth = parent_constraints.get("max_depth", 0)

    if parent_max_depth <= 0:
        return {
            "issued": False,
            "reason": "Parent delegation has no remaining delegation depth"
        }

    parent_actions = set(parent_dc.get("scope", {}).get("actions", []))
    requested_actions = set(requested_scope.get("actions", []))

    if not requested_actions.issubset(parent_actions):
        return {
            "issued": False,
            "reason": "Requested actions exceed parent delegated scope"
        }

    parent_resources = parent_dc.get("scope", {}).get("resources", [])
    requested_resources = requested_scope.get("resources", [])

    for r in requested_resources:
        allowed = False
        for pr in parent_resources:
            if pr.endswith("/*") and r.startswith(pr[:-2]):
                allowed = True
            elif r == pr:
                allowed = True

        if not allowed:
            return {
                "issued": False,
                "reason": "Requested resources exceed parent delegated scope",
                "resource": r
            }

    valid_until = min(
        now + request.get("ttl", 300),
        parent_constraints.get("valid_until", now)
    )

    delegation = {
        "type": ["DelegationCredential"],
        "delegation_id": "dc-" + str(uuid.uuid4()),
        "issuer": parent_dc.get("to"),
        "from": parent_dc.get("to"),
        "to": request.get("delegatee_did"),
        "scope": requested_scope,
        "constraints": {
            "valid_from": now,
            "valid_until": valid_until,
            "max_depth": parent_max_depth - 1,
            "context": request.get("context", parent_constraints.get("context", "maintenance"))
        },
        "status": "active",
        "parent_delegation_id": parent_dc.get("delegation_id"),
        "iat": now
    }

    signature = private_key.sign(canonical_json(delegation))

    return {
        "issued": True,
        "delegation_credential": delegation,
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "Ed25519",
            "verificationMethod": DAM_DID + "#key-1",
            "signature_b64": base64.b64encode(signature).decode()
        }
    }

@app.post("/issue-next-hop-delegation")
def issue_next_hop_delegation(request: dict):
    now = int(time.time())

    parent_dc = request.get("parent_delegation_credential", {})
    requested_scope = request.get(
        "scope",
        parent_dc.get("scope", {})
    )

    parent_constraints = parent_dc.get("constraints", {})
    parent_max_depth = parent_constraints.get("max_depth", 0)

    if parent_max_depth <= 0:
        return {
            "issued": False,
            "reason": "Parent delegation has no remaining delegation depth"
        }

    parent_actions = set(
        parent_dc.get("scope", {}).get("actions", [])
    )
    requested_actions = set(
        requested_scope.get("actions", [])
    )

    if not requested_actions.issubset(parent_actions):
        return {
            "issued": False,
            "reason": "Requested actions exceed parent delegated scope"
        }

    parent_resources = (
        parent_dc.get("scope", {}).get("resources", [])
    )
    requested_resources = requested_scope.get("resources", [])

    for resource in requested_resources:
        allowed = False

        for parent_resource in parent_resources:
            if (
                parent_resource.endswith("/*")
                and resource.startswith(parent_resource[:-2])
            ):
                allowed = True
            elif resource == parent_resource:
                allowed = True

        if not allowed:
            return {
                "issued": False,
                "reason":
                    "Requested resources exceed parent delegated scope",
                "resource": resource
            }

    valid_until = min(
        now + request.get("ttl", 3600),
        parent_constraints.get("valid_until", now)
    )

    delegation = {
        "type": ["DelegationCredential"],
        "delegation_id": "dc-" + str(uuid.uuid4()),
        "issuer": parent_dc.get("to"),
        "from": parent_dc.get("to"),
        "to": request.get("delegatee_did"),
        "scope": requested_scope,
        "constraints": {
            "valid_from": now,
            "valid_until": valid_until,
            "max_depth": parent_max_depth - 1,
            "context": request.get(
                "context",
                parent_constraints.get(
                    "context",
                    "maintenance"
                )
            )
        },
        "status": "active",
        "parent_delegation_id":
            parent_dc.get("delegation_id"),
        "iat": now
    }

    signature = private_key.sign(
        canonical_json(delegation)
    )

    return {
        "issued": True,
        "delegation_credential": delegation,
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "Ed25519",
            "verificationMethod":
                DAM_DID + "#key-1",
            "signature_b64":
                base64.b64encode(signature).decode()
        }
    }



# ---------------------------------------------------------------------------
# TEST ONLY: adversarial over-depth credential generation for unique_coda
# ---------------------------------------------------------------------------

@app.post("/issue-test-overdepth-delegation")
def issue_test_overdepth_delegation(request: dict):
    """
    Experiment-only endpoint.

    Produces a correctly signed and parent-linked delegation credential
    while deliberately bypassing the normal remaining-depth issuance check.
    Used to verify that the relying-domain CoD validator independently
    rejects over-depth chains.
    """
    now = int(time.time())

    parent_dc = request.get(
        "parent_delegation_credential",
        {}
    )

    if not parent_dc:
        return {
            "issued": False,
            "reason": "parent_delegation_credential is required"
        }

    parent_constraints = parent_dc.get(
        "constraints",
        {}
    )

    # Preserve the parent's scope exactly. The attack changes no authority.
    scope = parent_dc.get("scope", {})

    valid_until = min(
        now + request.get("ttl", 3600),
        parent_constraints.get("valid_until", now)
    )

    delegation = {
        "type": ["DelegationCredential"],
        "delegation_id": "dc-" + str(uuid.uuid4()),
        "issuer": parent_dc.get("to"),
        "from": parent_dc.get("to"),
        "to": request.get(
            "delegatee_did",
            "did:vendorB:VendorAgent"
        ),
        "scope": scope,
        "constraints": {
            "valid_from": now,
            "valid_until": valid_until,

            # Deliberately do NOT decrement below zero.
            # This keeps the individual credential structurally valid
            # while making the COMPLETE chain exceed the root depth bound.
            "max_depth": request.get(
                "forced_max_depth",
                0
            ),

            "context": parent_constraints.get(
                "context",
                "maintenance"
            )
        },
        "status": "active",
        "parent_delegation_id":
            parent_dc.get("delegation_id"),
        "iat": now
    }

    signature = private_key.sign(
        canonical_json(delegation)
    )

    return {
        "issued": True,
        "test_only": True,
        "delegation_credential": delegation,
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "Ed25519",
            "verificationMethod":
                DAM_DID + "#key-1",
            "signature_b64":
                base64.b64encode(signature).decode()
        }
    }
