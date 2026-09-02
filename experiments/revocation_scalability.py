from __future__ import annotations

import argparse
import csv
import math
import statistics
import time
from pathlib import Path
from typing import Dict, List

from benchmark_common import build_environment
from coda.capability import CapabilityValidationError


def measure_ms(function):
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


def run_trial(capability_count: int):
    env = build_environment(
        depth=3,
        policy_mode="local",
    )

    validator = env["validator"]
    revocations = env["revocations"]
    capability_service = env["capability_service"]
    chain = env["chain"]
    request = env["request"]

    validation = validator.validate(
        chain,
        evaluation_time=request.request_time,
    )

    if not validation.accepted:
        raise RuntimeError(
            "benchmark CoD unexpectedly failed validation"
        )

    capabilities = [
        capability_service.issue(
            subject_did=request.requester_did,
            chain=chain,
            effective_scope=validation.effective_scope,
            now=request.request_time,
        )
        for _ in range(capability_count)
    ]

    upstream_delegation_id = chain[0].delegation_id

    _, registration_ms = measure_ms(
        lambda: revocations.revoke(
            upstream_delegation_id,
            request.request_time + 1,
            "upstream authority withdrawn",
        )
    )

    rejected = 0
    leakage = 0

    def reject_all():
        nonlocal rejected, leakage

        for capability in capabilities:
            try:
                capability_service.verify(
                    capability.token,
                    required_scope=["diagnostics:read"],
                    expected_subject=request.requester_did,
                    expected_nonce=capability.nonce,
                    now=request.request_time + 2,
                )
            except CapabilityValidationError:
                rejected += 1
            else:
                leakage += 1

    _, rejection_ms = measure_ms(reject_all)

    if rejected != capability_count:
        raise RuntimeError(
            f"expected {capability_count} rejected capabilities, "
            f"got {rejected}"
        )

    if leakage != 0:
        raise RuntimeError(
            f"authorization leakage detected: {leakage}"
        )

    return {
        "registration_ms": registration_ms,
        "rejection_ms": rejection_ms,
        "rejected": rejected,
        "leakage": leakage,
    }


def benchmark_configuration(
    capability_count: int,
    runs: int,
    warmup: int,
):
    for _ in range(warmup):
        run_trial(capability_count)

    registration_samples = []
    rejection_samples = []
    total_rejected = 0
    total_leakage = 0

    for _ in range(runs):
        result = run_trial(capability_count)

        registration_samples.append(
            result["registration_ms"]
        )
        rejection_samples.append(
            result["rejection_ms"]
        )
        total_rejected += result["rejected"]
        total_leakage += result["leakage"]

    return {
        "registration": summarize(
            registration_samples
        ),
        "rejection": summarize(
            rejection_samples
        ),
        "total_rejected": total_rejected,
        "authorization_leakage": total_leakage,
    }


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Measure cascading revocation rejection-check "
            "latency in the reconstructed CoDA reference "
            "implementation."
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
        "--sizes",
        type=int,
        nargs="+",
        default=[1, 10, 50, 100, 500, 1000],
    )

    parser.add_argument(
        "--output",
        default="results/revocation_scalability.csv",
    )

    args = parser.parse_args()

    if args.runs < 1:
        raise SystemExit("--runs must be >= 1")

    if args.warmup < 0:
        raise SystemExit("--warmup must be >= 0")

    for size in args.sizes:
        if size < 1:
            raise SystemExit(
                "all capability counts must be >= 1"
            )

    rows = []

    print()
    print(
        "capabilities  rejection mean  rejection SD  "
        "registration mean  leakage"
    )
    print("-" * 72)

    for size in args.sizes:
        result = benchmark_configuration(
            capability_count=size,
            runs=args.runs,
            warmup=args.warmup,
        )

        rejection = result["rejection"]
        registration = result["registration"]

        print(
            f"{size:>12} "
            f"{rejection['mean_ms']:>15.3f} "
            f"{rejection['sd_ms']:>13.3f} "
            f"{registration['mean_ms']:>18.3f} "
            f"{result['authorization_leakage']:>8}"
        )

        rows.append(
            {
                "invalidated_capabilities": size,
                "runs": args.runs,
                "rejection_mean_ms": rejection["mean_ms"],
                "rejection_sd_ms": rejection["sd_ms"],
                "rejection_min_ms": rejection["min_ms"],
                "rejection_max_ms": rejection["max_ms"],
                "rejection_ci95_ms": rejection["ci95_ms"],
                "registration_mean_ms": registration["mean_ms"],
                "registration_sd_ms": registration["sd_ms"],
                "registration_min_ms": registration["min_ms"],
                "registration_max_ms": registration["max_ms"],
                "registration_ci95_ms": registration["ci95_ms"],
                "total_rejected": result["total_rejected"],
                "authorization_leakage": (
                    result["authorization_leakage"]
                ),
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
                "invalidated_capabilities",
                "runs",
                "rejection_mean_ms",
                "rejection_sd_ms",
                "rejection_min_ms",
                "rejection_max_ms",
                "rejection_ci95_ms",
                "registration_mean_ms",
                "registration_sd_ms",
                "registration_min_ms",
                "registration_max_ms",
                "registration_ci95_ms",
                "total_rejected",
                "authorization_leakage",
            ],
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)

    print()
    print(f"Results written to: {args.output}")
    print()
    print(
        "NOTE: Rejection latency measures the total time "
        "required to verify and reject all capabilities "
        "after one upstream delegation has been revoked."
    )
    print(
        "These are fresh measurements from the reconstructed "
        "reference implementation, not reproductions of "
        "historical manuscript latency values."
    )


if __name__ == "__main__":
    main()
