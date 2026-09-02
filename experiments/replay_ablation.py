from __future__ import annotations

import argparse
import csv
from pathlib import Path

from benchmark_common import build_environment
from coda.capability import (
    CapabilityService,
    CapabilityValidationError,
)


class ReplayAblationCapabilityService(CapabilityService):
    """
    Experimental ablation only.

    This subclass preserves all normal capability validation but
    deliberately clears the consumed-nonce state after successful
    verification so the same capability can be replayed.

    It must not be used in production.
    """

    def verify(self, *args, **kwargs):
        claims = super().verify(*args, **kwargs)

        nonce = claims.get("nonce")
        if isinstance(nonce, str):
            self._consumed_nonces.discard(nonce)

        return claims


def run_normal_case():
    env = build_environment(
        depth=3,
        policy_mode="local",
    )

    service = env["capability_service"]
    chain = env["chain"]
    request = env["request"]
    validator = env["validator"]

    validation = validator.validate(
        chain,
        evaluation_time=request.request_time,
    )

    if not validation.accepted:
        raise RuntimeError(
            "benchmark CoD unexpectedly failed validation"
        )

    capability = service.issue(
        subject_did=request.requester_did,
        chain=chain,
        effective_scope=validation.effective_scope,
        now=request.request_time,
    )

    service.verify(
        capability.token,
        required_scope=["diagnostics:read"],
        expected_subject=request.requester_did,
        expected_nonce=capability.nonce,
        now=request.request_time + 1,
    )

    second_use_accepted = True

    try:
        service.verify(
            capability.token,
            required_scope=["diagnostics:read"],
            expected_subject=request.requester_did,
            expected_nonce=capability.nonce,
            now=request.request_time + 2,
        )
    except CapabilityValidationError:
        second_use_accepted = False

    return {
        "mode": "normal_nonce_consumption",
        "first_use_accepted": True,
        "second_use_accepted": second_use_accepted,
    }


def run_ablation_case():
    env = build_environment(
        depth=3,
        policy_mode="local",
    )

    chain = env["chain"]
    request = env["request"]
    validator = env["validator"]
    revocations = env["revocations"]

    validation = validator.validate(
        chain,
        evaluation_time=request.request_time,
    )

    if not validation.accepted:
        raise RuntimeError(
            "benchmark CoD unexpectedly failed validation"
        )

    normal_service = env["capability_service"]

    ablation_service = ReplayAblationCapabilityService(
        issuer_did=normal_service.issuer_did,
        private_key=normal_service.private_key,
        public_key=normal_service.public_key,
        revocations=revocations,
        default_lifetime=normal_service.default_lifetime,
    )

    capability = ablation_service.issue(
        subject_did=request.requester_did,
        chain=chain,
        effective_scope=validation.effective_scope,
        now=request.request_time,
    )

    ablation_service.verify(
        capability.token,
        required_scope=["diagnostics:read"],
        expected_subject=request.requester_did,
        expected_nonce=capability.nonce,
        now=request.request_time + 1,
    )

    second_use_accepted = True

    try:
        ablation_service.verify(
            capability.token,
            required_scope=["diagnostics:read"],
            expected_subject=request.requester_did,
            expected_nonce=capability.nonce,
            now=request.request_time + 2,
        )
    except CapabilityValidationError:
        second_use_accepted = False

    return {
        "mode": "nonce_consumption_disabled",
        "first_use_accepted": True,
        "second_use_accepted": second_use_accepted,
    }


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Replay-protection ablation for the reconstructed "
            "CoDA reference implementation."
        )
    )

    parser.add_argument(
        "--output",
        default="results/replay_ablation.csv",
    )

    args = parser.parse_args()

    rows = [
        run_normal_case(),
        run_ablation_case(),
    ]

    Path(args.output).parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with open(
        args.output,
        "w",
        newline="",
        encoding="utf-8",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "mode",
                "first_use_accepted",
                "second_use_accepted",
            ],
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)

    print()
    for row in rows:
        print(
            f"{row['mode']}: "
            f"first_use_accepted={row['first_use_accepted']}, "
            f"second_use_accepted={row['second_use_accepted']}"
        )

    print()
    print(f"Results written to: {args.output}")
    print()
    print(
        "NOTE: nonce_consumption_disabled is an experimental "
        "ablation only and deliberately weakens replay protection."
    )


if __name__ == "__main__":
    main()
