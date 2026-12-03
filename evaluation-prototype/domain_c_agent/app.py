import os
import time
import json
import base64
from fastapi import FastAPI
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

app = FastAPI()

DOMAIN_NAME = os.getenv("DOMAIN_NAME", "LogisticsC")
DOMAIN_ROLE = os.getenv("DOMAIN_ROLE", "external_domain")
DAM_DID = os.getenv("DAM_DID", "did:logisticsC:DAMC")
AGENT_DID = os.getenv("AGENT_DID", "did:logisticsC:LogisticsAgent")

@app.get("/domain-info")
def domain_info():
    return {
        "domain_name": DOMAIN_NAME,
        "domain_role": DOMAIN_ROLE,
        "dam_did": DAM_DID,
        "agent_did": AGENT_DID
    }



DOMAIN_C_DID = "did:example:domain-c"

private_key = ed25519.Ed25519PrivateKey.generate()
public_key = private_key.public_key()

public_key_pem = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

known_users = {
    "charlie": {
        "id": "did:example:dt-charlie",
        "domain": "domain-c",
        "role": "external-inspector",
        "assurance": "basic"
    }
}


def canonical_json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


@app.get("/did")
def did_document():
    return {
        "id": DOMAIN_C_DID,
        "verification_method": {
            "id": DOMAIN_C_DID + "#key-1",
            "type": "Ed25519VerificationKey2020",
            "public_key_pem": public_key_pem.decode()
        }
    }


@app.post("/verify-user")
def verify_user(request: dict):
    user = request.get("user")

    if user not in known_users:
        return {
            "verified": False,
            "reason": "User is unknown to Domain C"
        }

    return {
        "verified": True,
        "user": user,
        "evidence": known_users[user]
    }


@app.post("/issue-vc")
def issue_vc(request: dict):
    user = request.get("user")
    resource = request.get("resource")
    action = request.get("action")
    audience = request.get("audience", "domain-b")

    if user not in known_users:
        return {
            "issued": False,
            "reason": "User is unknown to Domain C"
        }

    now = int(time.time())

    vc = {
        "type": ["VerifiableCredential", "DelegationCredential"],
        "issuer": DOMAIN_C_DID,
        "credentialSubject": {
            "id": known_users[user]["id"],
            "user": user,
            "role": known_users[user]["role"],
            "domain": known_users[user]["domain"],
            "delegated_scope": {
                "resource": resource,
                "actions": [action],
                "audience": audience,
                "delegation_depth": 1
            }
        },
        "iat": now,
        "exp": now + 900
    }

    vc_bytes = canonical_json(vc)
    signature = private_key.sign(vc_bytes)

    vc_envelope = {
        "vc": vc,
        "proof": {
            "type": "DataIntegrityProof",
            "cryptosuite": "Ed25519",
            "verificationMethod": DOMAIN_C_DID + "#key-1",
            "signature_b64": base64.b64encode(signature).decode()
        }
    }

    return {
        "issued": True,
        "vc_envelope": vc_envelope
    }