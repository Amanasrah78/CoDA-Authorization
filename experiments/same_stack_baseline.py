from __future__ import annotations

import argparse
import csv
import math
import statistics
import time
from pathlib import Path
from typing import Callable, Dict, List

from benchmark_common import build_environment
from coda.credentials import verify_credential_signature
from coda.did import DIDResolutionError


def measure_ms(function: Callable[[], bool]):
    start = time.perf_counter_ns()
    result = function()
    end = time.perf_counter_ns()
    return result, (end - start) / 1_000_000.0


def summarize(values: List[float]) -> Dict[str, float]:
    if not values:
        raise ValueError("cannot summarize an empty sample")

    count = len(values)
    mean = statistics.mean(values)
    sd = statistics.stdev(values) if count > 1 else 0.0
    ci95 = (
        1.96 * sd / math.sqrt(count)
        if count > 1
        else 0.0
    )

    return {
        "runs": count,
        "mean_ms": mean,
        "sd_ms": sd,
        "min_ms": min(values),
        "max_ms": max(values),
        "ci95_ms": ci95,
    }


def context_matches(request, credentials) -> bool:
    inherited_context = {}

    for credential in credentials:
        for key, value in credential.context_constraints.items():
            inherited_context[key] = value

    for key, required_value in inherited_context.items():
        if request.context.get(key) != required_value:
            return False

    return True


def benchmark(
    runs: int,
    warmup: int,
):
    env = build_environment(
        depth=3,
        policy_mode="local",
    )

    registry = env["registry"]
    revocations = env["revocations"]
    validator = env["validator"]
    policy = env["policy"]
    chain = env["chain"]
    request = env["request"]

    terminal = chain[-1]

    # ---------------------------------------------------------
    # Variant 1: local policy only.
    #
    # The effective permission is supplied directly. No
    # delegation credential or CoD validation is performed.
    # ---------------------------------------------------------
    def local_policy_only() -> bool:
        decision = policy.evaluate(
            request,
            ["diagnostics:read"],
        )
        return decision.allowed

    # ---------------------------------------------------------
    # Variant 2: flat signed credential.
    #
    # Validate only the terminal delegation credential rather
    # than the complete delegation path, then apply local policy.
    # ---------------------------------------------------------
    def flat_signed_credential() -> bool:
        if request.requester_did != terminal.subject_did:
            return False

        if not (
            terminal.valid_from
            <= request.request_time
            <= terminal.valid_until
        ):
            return False

        if revocations.is_revoked(
            terminal.delegation_id
        ):
            return False

        try:
            issuer_key = registry.resolve(
                terminal.issuer_did
            )
        except DIDResolutionError:
            return False

        if not verify_credential_signature(
            terminal,
            issuer_key,
        ):
            return False

        if not context_matches(
            request,
            [terminal],
        ):
            return False

        decision = policy.evaluate(
            request,
            terminal.scope,
        )
        return decision.allowed

    # ---------------------------------------------------------
    # Variant 3: full CoD validation with local policy.
    #
    # Validate the complete bounded delegation path before
    # applying requester/context checks and local policy.
    #
    # Capability issuance and ledger anchoring are deliberately
    # excluded so this benchmark isolates authorization logic.
    # ---------------------------------------------------------
    def full_cod_with_local_policy() -> bool:
        validation = validator.validate(
            chain,
            evaluation_time=request.request_time,
        )

        if not validation.accepted:
            return False

        if request.requester_did != chain[-1].subject_did:
            return False

        if not context_matches(
            request,
            chain,
        ):
            return False

        decision = policy.evaluate(
            request,
            validation.effective_scope,
        )
        return decision.allowed

    variants = [
        (
            "local_policy_only",
            local_policy_only,
        ),
        (
            "flat_signed_credential",
            flat_signed_credential,
        ),
        (
            "full_cod_with_local_policy",
            full_cod_with_local_policy,
        ),
    ]

    # Warm every path before retaining samples.
    for _, function in variants:
        for _ in range(warmup):
            if not function():
                raise RuntimeError(
                    "warm-up authorization unexpectedly failed"
                )

    samples = {
        name: []
        for name, _ in variants
    }

    # Interleave the variants to reduce systematic timing drift.
    for _ in range(runs):
        for name, function in variants:
            accepted, elapsed_ms = measure_ms(
                function
            )

            if not accepted:
                raise RuntimeError(
                    f"{name} unexpectedly rejected "
                    "the benchmark request"
                )

            samples[name].append(elapsed_ms)

    return {
        name: summarize(values)
        for name, values in samples.items()
    }


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Same-stack CoDA authorization baseline for the "
            "reconstructed reference implementation."
        )
    )

    parser.add_argument(
        "--runs",
        type=int,
        default=100,
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=10,
    )
    parser.add_argument(
        "--output",
        default="results/same_stack_baseline.csv",
    )

    args = parser.parse_args()

    if args.runs < 1:
        raise SystemExit("--runs must be >= 1")

    if args.warmup < 0:
        raise SystemExit("--warmup must be >= 0")

    results = benchmark(
        runs=args.runs,
        warmup=args.warmup,
    )

    print()
    print(
        "variant                         "
        "mean(ms)    sd(ms)   min(ms)   "
        "max(ms)  95%CI(ms)"
    )
    print("-" * 86)

    rows = []

    for variant, stats in results.items():
        print(
            f"{variant:<31} "
            f"{stats['mean_ms']:>9.3f} "
            f"{stats['sd_ms']:>9.3f} "
            f"{stats['min_ms']:>9.3f} "
            f"{stats['max_ms']:>9.3f} "
            f"{stats['ci95_ms']:>9.3f}"
        )

        rows.append(
            {
                "variant": variant,
                **stats,
            }
        )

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
                "variant",
                "runs",
                "mean_ms",
                "sd_ms",
                "min_ms",
                "max_ms",
                "ci95_ms",
            ],
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)

    print()
    print(f"Results written to: {args.output}")
    print()
    print(
        "NOTE: These are fresh measurements from the "
        "reconstructed reference implementation."
    )
    print(
        "They are not reproductions of historical "
        "manuscript latency values."
    )


if __name__ == "__main__":
    main()
