import time
import json
import os
from fastapi import FastAPI

app = FastAPI()

LEDGER_FILE = "/data/ledger.json"
REVOCATION_FILE = "/data/revoked_delegations.json"

@app.get("/ledger")
def get_ledger():
    return load_ledger()

def load_ledger():
    if not os.path.exists(LEDGER_FILE):
        return {}

    with open(LEDGER_FILE, "r") as f:
        return json.load(f)


def save_ledger(ledger):
    os.makedirs("/data", exist_ok=True)

    with open(LEDGER_FILE, "w") as f:
        json.dump(ledger, f, indent=2)




def load_revoked_delegations():
    if not os.path.exists(REVOCATION_FILE):
        return {}

    with open(REVOCATION_FILE, "r") as f:
        return json.load(f)


def save_revoked_delegations(revoked):
    os.makedirs("/data", exist_ok=True)

    with open(REVOCATION_FILE, "w") as f:
        json.dump(revoked, f, indent=2)


@app.post("/anchor")
def anchor(request: dict):
    ledger = load_ledger()

    permit_id = request.get("permit_id")
    permit_hash = request.get("permit_hash")
    issuer = request.get("issuer")

    if not permit_id or not permit_hash or not issuer:
        return {
            "anchored": False,
            "reason": "permit_id, permit_hash, and issuer are required"
        }

    ledger[permit_id] = {
        "permit_id": permit_id,
        "permit_hash": request.get("permit_hash"),
        "issuer": request.get("issuer"),
        "type": request.get("type", "Permit"),
        "cod_hash": request.get("cod_hash"),
        "delegation_ids": request.get("delegation_ids", []),
        "status": "active",
        "timestamp": int(time.time())
    }

    save_ledger(ledger)

    return {
        "anchored": True,
        "record": ledger[permit_id]
    }


@app.post("/revoke")
def revoke(request: dict):
    ledger = load_ledger()

    permit_id = request.get("permit_id")

    if permit_id not in ledger:
        return {
            "revoked": False,
            "reason": "permit_id not found"
        }

    ledger[permit_id]["status"] = "revoked"
    ledger[permit_id]["revoked_at"] = int(time.time())

    save_ledger(ledger)

    return {
        "revoked": True,
        "record": ledger[permit_id]
    }


@app.post("/status")
def status(request: dict):
    ledger = load_ledger()

    permit_id = request.get("permit_id")

    if permit_id not in ledger:
        return {
            "found": False,
            "reason": "permit_id not found"
        }

    return {
        "found": True,
        "record": ledger[permit_id]
    }


@app.get("/all")
def all_records():
    return load_ledger()

@app.post("/tamper-hash")
def tamper_hash(request: dict):
    ledger = load_ledger()

    permit_id = request.get("permit_id")

    if permit_id not in ledger:
        return {
            "tampered": False,
            "reason": "permit_id not found"
        }

    ledger[permit_id]["permit_hash"] = "tampered_hash_value"
    save_ledger(ledger)

    return {
        "tampered": True,
        "record": ledger[permit_id]
    }

@app.post("/revoke-by-cod-hash")
def revoke_by_cod_hash(request: dict):
    ledger = load_ledger()

    cod_hash = request.get("cod_hash")
    reason = request.get("reason", "delegation revoked")

    if not cod_hash:
        return {
            "revoked": False,
            "reason": "cod_hash is required"
        }

    revoked_records = []

    for permit_id, record in ledger.items():
        if record.get("cod_hash") == cod_hash:
            record["status"] = "revoked"
            record["revocation_reason"] = reason
            record["revoked_at"] = int(time.time())
            revoked_records.append(record)

    save_ledger(ledger)

    return {
        "revoked": True,
        "cod_hash": cod_hash,
        "revoked_count": len(revoked_records),
        "revoked_records": revoked_records
    }

# ---------------------------------------------------------------------------
# TEST ONLY: reset accountability state for controlled experiments
# ---------------------------------------------------------------------------

@app.post("/reset-test-only")
def reset_test_only():
    """
    Experiment-only endpoint.
    Clears accountability and persistent delegation-revocation state.
    """
    save_ledger({})
    save_revoked_delegations({})

    return {
        "reset": True,
        "records": 0,
        "revoked_delegations": 0
    }


# ---------------------------------------------------------------------------
# Persistent delegation revocation
# ---------------------------------------------------------------------------

@app.post("/delegation-status")
def delegation_status(request: dict):
    delegation_ids = request.get("delegation_ids", [])
    revoked = load_revoked_delegations()

    matches = [
        delegation_id
        for delegation_id in delegation_ids
        if delegation_id in revoked
    ]

    return {
        "revoked": bool(matches),
        "revoked_delegation_ids": matches,
        "revocation_records": {
            delegation_id: revoked[delegation_id]
            for delegation_id in matches
        }
    }


@app.post("/revoke-by-delegation-id")
def revoke_by_delegation_id(request: dict):
    ledger = load_ledger()
    revoked = load_revoked_delegations()

    delegation_id = request.get("delegation_id")
    cod_hash = request.get("cod_hash")
    reason = request.get(
        "reason",
        "delegation revoked"
    )

    if not delegation_id:
        return {
            "revoked": False,
            "reason": "delegation_id is required"
        }

    revoked_at = int(time.time())

    revoked[delegation_id] = {
        "delegation_id": delegation_id,
        "reason": reason,
        "revoked_at": revoked_at
    }

    save_revoked_delegations(revoked)

    revoked_records = []

    for permit_id, record in ledger.items():

        delegation_ids = record.get(
            "delegation_ids",
            []
        )

        contains_revoked_delegation = (
            delegation_id in delegation_ids
        )

        # Compatibility with capabilities created before
        # delegation_ids were stored.
        exact_legacy_chain = (
            bool(cod_hash)
            and record.get("cod_hash") == cod_hash
        )

        if (
            contains_revoked_delegation
            or exact_legacy_chain
        ):
            record["status"] = "revoked"
            record["revocation_reason"] = reason
            record["revoked_delegation_id"] = delegation_id
            record["revoked_at"] = revoked_at
            revoked_records.append(record)

    save_ledger(ledger)

    return {
        "revoked": True,
        "delegation_id": delegation_id,
        "cod_hash": cod_hash,
        "revoked_count": len(revoked_records),
        "revoked_records": revoked_records
    }
