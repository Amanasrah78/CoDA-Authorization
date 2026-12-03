import time
import json
import os
from fastapi import FastAPI

app = FastAPI()

LEDGER_FILE = "/data/ledger.json"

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