package authz

default allow := false

allow if {
    input.identity_evidence.domain == "domain-a"
    input.identity_evidence.role == "maintenance-engineer"
    input.resource == "robot7"
    input.action == "maintenance"
    input.strategy.ttl <= 900
    "credential" in input.strategy.required_evidence
}

allow if {
    input.identity_evidence.domain == "domain-c"
    input.identity_evidence.role == "external-inspector"
    input.resource == "robot7"
    input.action == "inspection"
    input.strategy.ttl <= 900
    "credential" in input.strategy.required_evidence
    "attestation" in input.strategy.required_evidence
}