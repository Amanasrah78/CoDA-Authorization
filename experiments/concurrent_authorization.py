from __future__ import annotations

import argparse
import csv
import math
import multiprocessing as mp
import os
import re
import statistics
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List

import httpx
import psutil
import uvicorn

from benchmark_common import NOW, build_environment
from coda.service import create_app


def build_payload(environment) -> Dict:
    request = environment["request"]

    chain = []
    for credential in environment["chain"]:
        chain.append(
            {
                "delegation_id": credential.delegation_id,
                "issuer_did": credential.issuer_did,
                "subject_did": credential.subject_did,
                "scope": list(credential.scope),
                "valid_from": credential.valid_from,
                "valid_until": credential.valid_until,
                "remaining_depth": credential.remaining_depth,
                "usage_constraints": dict(
                    credential.usage_constraints
                ),
                "context_constraints": dict(
                    credential.context_constraints
                ),
                "signature": credential.signature,
            }
        )

    return {
        "requester_did": request.requester_did,
        "relying_domain": request.relying_domain,
        "action": request.action,
        "resource": request.resource,
        "context": dict(request.context),
        "chain": chain,
        "anchor_to_ledger": False,
    }


def server_main(connection, host: str, port: int):
    try:
        environment = build_environment(
            depth=3,
            policy_mode="opa",
        )
        opa_client = httpx.Client(
            limits=httpx.Limits(
                max_connections=128,
                max_keepalive_connections=128,
                keepalive_expiry=30.0,
            ),
        )

        environment["policy"].client = opa_client
        payload = build_payload(environment)

        # The benchmark credentials use benchmark_common.NOW.
        app = create_app(
            environment["service"],
            clock=lambda: NOW,
        )

        connection.send(
            {
                "ok": True,
                "payload": payload,
            }
        )
        connection.close()

        config = uvicorn.Config(
            app=app,
            host=host,
            port=port,
            log_level="error",
            access_log=False,
        )

        server = uvicorn.Server(config)
        try:
            server.run()
        finally:
            opa_client.close()

    except BaseException as exc:
        try:
            connection.send(
                {
                    "ok": False,
                    "error": repr(exc),
                }
            )
            connection.close()
        except Exception:
            pass
        raise


def percentile(values: List[float], p: float) -> float:
    if not values:
        return float("nan")

    ordered = sorted(values)

    if len(ordered) == 1:
        return ordered[0]

    position = (len(ordered) - 1) * (p / 100.0)
    lower = math.floor(position)
    upper = math.ceil(position)

    if lower == upper:
        return ordered[lower]

    fraction = position - lower

    return (
        ordered[lower]
        + fraction * (ordered[upper] - ordered[lower])
    )


def mean_or_nan(values: List[float]) -> float:
    if not values:
        return float("nan")
    return statistics.mean(values)


def parse_memory_mib(value: str) -> float:
    # Docker examples:
    #   12.4MiB
    #   1.2GiB
    match = re.fullmatch(
        r"\s*([0-9.]+)\s*([A-Za-z]+)\s*",
        value,
    )

    if match is None:
        raise ValueError(
            f"cannot parse Docker memory value: {value!r}"
        )

    number = float(match.group(1))
    unit = match.group(2)

    factors = {
        "B": 1.0 / (1024.0 * 1024.0),
        "KiB": 1.0 / 1024.0,
        "MiB": 1.0,
        "GiB": 1024.0,
        "kB": 1000.0 / (1024.0 * 1024.0),
        "MB": 1_000_000.0 / (1024.0 * 1024.0),
        "GB": 1_000_000_000.0 / (1024.0 * 1024.0),
    }

    if unit not in factors:
        raise ValueError(
            f"unsupported Docker memory unit: {unit}"
        )

    return number * factors[unit]


class ResourceSampler:
    def __init__(
        self,
        server_pid: int,
        opa_container: str,
        interval: float = 0.5,
    ):
        self.server_process = psutil.Process(server_pid)
        self.opa_container = opa_container
        self.interval = interval

        self.stop_event = threading.Event()

        self.server_cpu: List[float] = []
        self.server_rss: List[float] = []

        self.opa_cpu: List[float] = []
        self.opa_memory: List[float] = []

        self.server_thread = None
        self.docker_thread = None

    def start(self):
        self.stop_event.clear()

        # Prime psutil CPU accounting.
        self.server_process.cpu_percent(interval=None)

        self.server_rss.append(
            self.server_process.memory_info().rss
            / (1024.0 * 1024.0)
        )

        self.server_thread = threading.Thread(
            target=self._sample_server,
            daemon=True,
        )

        self.docker_thread = threading.Thread(
            target=self._sample_docker,
            daemon=True,
        )

        self.server_thread.start()
        self.docker_thread.start()

    def _sample_server(self):
        while not self.stop_event.wait(self.interval):
            try:
                cpu = self.server_process.cpu_percent(
                    interval=None
                )
                rss = (
                    self.server_process.memory_info().rss
                    / (1024.0 * 1024.0)
                )
            except psutil.Error:
                break

            self.server_cpu.append(cpu)
            self.server_rss.append(rss)

    def _sample_docker(self):
        while not self.stop_event.is_set():
            try:
                result = subprocess.run(
                    [
                        "docker",
                        "stats",
                        "--no-stream",
                        "--format",
                        "{{.CPUPerc}}|{{.MemUsage}}",
                        self.opa_container,
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                )

                line = result.stdout.strip()

                if line and "|" in line:
                    cpu_text, memory_text = (
                        line.split("|", 1)
                    )

                    cpu = float(
                        cpu_text.strip().rstrip("%")
                    )

                    used_memory = (
                        memory_text
                        .split("/", 1)[0]
                        .strip()
                    )

                    memory = parse_memory_mib(
                        used_memory
                    )

                    self.opa_cpu.append(cpu)
                    self.opa_memory.append(memory)

            except (
                subprocess.SubprocessError,
                ValueError,
                IndexError,
            ):
                pass

            if self.stop_event.wait(self.interval):
                break

    def stop(self):
        self.stop_event.set()

        if self.server_thread is not None:
            self.server_thread.join(timeout=5.0)

        if self.docker_thread is not None:
            self.docker_thread.join(timeout=5.0)

    def summary(self) -> Dict[str, float]:
        return {
            "server_cpu_mean_pct": mean_or_nan(
                self.server_cpu
            ),
            "server_rss_mean_mib": mean_or_nan(
                self.server_rss
            ),
            "server_rss_peak_mib": (
                max(self.server_rss)
                if self.server_rss
                else float("nan")
            ),
            "opa_cpu_mean_pct": mean_or_nan(
                self.opa_cpu
            ),
            "opa_memory_mean_mib": mean_or_nan(
                self.opa_memory
            ),
            "opa_memory_peak_mib": (
                max(self.opa_memory)
                if self.opa_memory
                else float("nan")
            ),
        }

def wait_for_url(
    url: str,
    timeout_seconds: float = 20.0,
):
    deadline = time.monotonic() + timeout_seconds

    while time.monotonic() < deadline:
        try:
            response = httpx.get(
                url,
                timeout=1.0,
            )

            if response.status_code == 200:
                return

        except httpx.HTTPError:
            pass

        time.sleep(0.1)

    raise RuntimeError(
        f"service did not become ready: {url}"
    )


def get_opa_container() -> str:
    result = subprocess.run(
        [
            "docker",
            "compose",
            "ps",
            "-q",
            "opa",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    container = result.stdout.strip()

    if not container:
        raise RuntimeError(
            "OPA container is not running. "
            "Run: docker compose up -d"
        )

    return container


def run_load(
    url: str,
    payload: Dict,
    concurrency: int,
    duration_seconds: float,
) -> Dict:
    if concurrency < 1:
        raise ValueError("concurrency must be >= 1")

    start_event = threading.Event()
    ready_condition = threading.Condition()
    ready_count = 0
    deadline = 0.0

    def worker():
        nonlocal ready_count

        latencies = []
        accepted = 0
        failed = 0
        errors = []

        with httpx.Client(timeout=10.0) as client:
            with ready_condition:
                ready_count += 1
                ready_condition.notify_all()

            start_event.wait()

            while time.perf_counter() < deadline:
                start_ns = time.perf_counter_ns()

                try:
                    response = client.post(
                        url,
                        json=payload,
                    )
                    response.raise_for_status()
                    body = response.json()

                    if body.get("accepted") is True:
                        accepted += 1
                    else:
                        failed += 1

                        if len(errors) < 3:
                            errors.append(
                                str(body.get("reason"))
                            )

                except Exception as exc:
                    failed += 1

                    if len(errors) < 3:
                        errors.append(
                            f"{type(exc).__name__}: {exc}"
                        )

                end_ns = time.perf_counter_ns()

                latencies.append(
                    (end_ns - start_ns) / 1_000_000.0
                )

        return {
            "latencies": latencies,
            "accepted": accepted,
            "failed": failed,
            "errors": errors,
        }

    with ThreadPoolExecutor(
        max_workers=concurrency
    ) as executor:
        futures = [
            executor.submit(worker)
            for _ in range(concurrency)
        ]

        with ready_condition:
            ready = ready_condition.wait_for(
                lambda: ready_count == concurrency,
                timeout=30.0,
            )

        if not ready:
            start_event.set()
            raise RuntimeError(
                "worker threads did not become ready"
            )

        start = time.perf_counter()
        deadline = start + duration_seconds
        start_event.set()

        results = [
            future.result()
            for future in futures
        ]

        elapsed = time.perf_counter() - start

    latencies = []
    accepted = 0
    failed = 0
    errors = []

    for result in results:
        latencies.extend(result["latencies"])
        accepted += result["accepted"]
        failed += result["failed"]

        for error in result["errors"]:
            if len(errors) < 5:
                errors.append(error)

    total = accepted + failed

    return {
        "latencies": latencies,
        "accepted": accepted,
        "failed": failed,
        "errors": errors,
        "requests": total,
        "elapsed_seconds": elapsed,
        "throughput_rps": (
            total / elapsed
            if elapsed > 0
            else float("nan")
        ),
        "mean_latency_ms": mean_or_nan(latencies),
        "p95_latency_ms": percentile(
            latencies,
            95.0,
        ),
        "success_rate_pct": (
            100.0 * accepted / total
            if total
            else 0.0
        ),
    }


def write_csv(
    path: str,
    rows: List[Dict],
    fieldnames: List[str],
):
    output = Path(path)
    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with output.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=fieldnames,
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Concurrent three-hop CoDA authorization "
            "benchmark using the FastAPI REST interface "
            "and OPA, with ledger anchoring excluded."
        )
    )

    parser.add_argument(
        "--levels",
        type=int,
        nargs="+",
        default=[1, 5, 10, 25, 50, 100],
    )

    parser.add_argument(
        "--trials",
        type=int,
        default=5,
    )

    parser.add_argument(
        "--warmup",
        type=float,
        default=2.0,
        help="warm-up duration per trial in seconds",
    )

    parser.add_argument(
        "--duration",
        type=float,
        default=10.0,
        help="retained measurement duration per trial",
    )

    parser.add_argument(
        "--cooldown",
        type=float,
        default=1.0,
        help="pause between retained trials",
    )

    parser.add_argument(
        "--sample-interval",
        type=float,
        default=0.5,
    )

    parser.add_argument(
        "--host",
        default="127.0.0.1",
    )

    parser.add_argument(
        "--port",
        type=int,
        default=8765,
    )

    parser.add_argument(
        "--output",
        default=(
            "results/concurrent_authorization.csv"
        ),
    )

    parser.add_argument(
        "--trials-output",
        default=(
            "results/"
            "concurrent_authorization_trials.csv"
        ),
    )

    args = parser.parse_args()

    if args.trials < 1:
        raise SystemExit("--trials must be >= 1")

    if args.duration <= 0:
        raise SystemExit("--duration must be > 0")

    if args.warmup < 0:
        raise SystemExit("--warmup must be >= 0")

    if args.sample_interval <= 0:
        raise SystemExit(
            "--sample-interval must be > 0"
        )

    for level in args.levels:
        if level < 1:
            raise SystemExit(
                "all concurrency levels must be >= 1"
            )

    # Confirm OPA before starting the CoDA service.
    wait_for_url(
        "http://127.0.0.1:8181/health",
        timeout_seconds=5.0,
    )

    opa_container = get_opa_container()

    context = mp.get_context("spawn")
    parent_connection, child_connection = (
        context.Pipe()
    )

    server_process = context.Process(
        target=server_main,
        args=(
            child_connection,
            args.host,
            args.port,
        ),
    )

    server_process.start()
    child_connection.close()

    try:
        if not parent_connection.poll(30.0):
            raise RuntimeError(
                "CoDA server initialization timed out"
            )

        message = parent_connection.recv()
        parent_connection.close()

        if message.get("ok") is not True:
            raise RuntimeError(
                "CoDA server initialization failed: "
                f"{message.get('error')}"
            )

        payload = message["payload"]

        health_url = (
            f"http://{args.host}:{args.port}/health"
        )
        authorize_url = (
            f"http://{args.host}:{args.port}/authorize"
        )

        wait_for_url(
            health_url,
            timeout_seconds=20.0,
        )

        print()
        print(
            "Concurrent three-hop CoDA authorization"
        )
        print(
            "FastAPI REST + OPA; ledger anchoring excluded"
        )
        print(
            f"CoDA server PID: {server_process.pid}"
        )
        print(
            f"OPA container: {opa_container[:12]}"
        )
        print()

        trial_rows = []
        summary_rows = []

        for concurrency in args.levels:
            all_latencies = []
            throughput_values = []

            server_cpu_values = []
            server_rss_values = []
            server_rss_peaks = []

            opa_cpu_values = []
            opa_memory_values = []
            opa_memory_peaks = []

            total_accepted = 0
            total_failed = 0
            total_requests = 0

            print(
                f"Concurrency {concurrency}"
            )

            for trial in range(
                1,
                args.trials + 1,
            ):
                if args.warmup > 0:
                    run_load(
                        url=authorize_url,
                        payload=payload,
                        concurrency=concurrency,
                        duration_seconds=args.warmup,
                    )

                sampler = ResourceSampler(
                    server_pid=server_process.pid,
                    opa_container=opa_container,
                    interval=args.sample_interval,
                )

                sampler.start()

                try:
                    result = run_load(
                        url=authorize_url,
                        payload=payload,
                        concurrency=concurrency,
                        duration_seconds=args.duration,
                    )
                finally:
                    sampler.stop()

                resources = sampler.summary()

                all_latencies.extend(
                    result["latencies"]
                )

                throughput_values.append(
                    result["throughput_rps"]
                )

                server_cpu_values.append(
                    resources[
                        "server_cpu_mean_pct"
                    ]
                )
                server_rss_values.append(
                    resources[
                        "server_rss_mean_mib"
                    ]
                )
                server_rss_peaks.append(
                    resources[
                        "server_rss_peak_mib"
                    ]
                )

                opa_cpu_values.append(
                    resources[
                        "opa_cpu_mean_pct"
                    ]
                )
                opa_memory_values.append(
                    resources[
                        "opa_memory_mean_mib"
                    ]
                )
                opa_memory_peaks.append(
                    resources[
                        "opa_memory_peak_mib"
                    ]
                )

                total_accepted += result["accepted"]
                total_failed += result["failed"]
                total_requests += result["requests"]

                trial_rows.append(
                    {
                        "concurrency": concurrency,
                        "trial": trial,
                        "requests": result["requests"],
                        "elapsed_seconds": (
                            result["elapsed_seconds"]
                        ),
                        "throughput_rps": (
                            result["throughput_rps"]
                        ),
                        "mean_latency_ms": (
                            result["mean_latency_ms"]
                        ),
                        "p95_latency_ms": (
                            result["p95_latency_ms"]
                        ),
                        "success_rate_pct": (
                            result["success_rate_pct"]
                        ),
                        "server_cpu_mean_pct": (
                            resources[
                                "server_cpu_mean_pct"
                            ]
                        ),
                        "server_rss_mean_mib": (
                            resources[
                                "server_rss_mean_mib"
                            ]
                        ),
                        "server_rss_peak_mib": (
                            resources[
                                "server_rss_peak_mib"
                            ]
                        ),
                        "opa_cpu_mean_pct": (
                            resources[
                                "opa_cpu_mean_pct"
                            ]
                        ),
                        "opa_memory_mean_mib": (
                            resources[
                                "opa_memory_mean_mib"
                            ]
                        ),
                        "opa_memory_peak_mib": (
                            resources[
                                "opa_memory_peak_mib"
                            ]
                        ),
                        "failed_requests": (
                            result["failed"]
                        ),
                    }
                )

                print(
                    f"  trial {trial}: "
                    f"{result['throughput_rps']:.1f} req/s, "
                    f"mean={result['mean_latency_ms']:.2f} ms, "
                    f"p95={result['p95_latency_ms']:.2f} ms, "
                    f"success={result['success_rate_pct']:.2f}%"
                )

                if result["errors"]:
                    print(
                        "    sample errors: "
                        + " | ".join(
                            result["errors"]
                        )
                    )

                if args.cooldown > 0:
                    time.sleep(args.cooldown)

            throughput_mean = mean_or_nan(
                throughput_values
            )

            throughput_sd = (
                statistics.stdev(
                    throughput_values
                )
                if len(throughput_values) > 1
                else 0.0
            )

            success_rate = (
                100.0
                * total_accepted
                / total_requests
                if total_requests
                else 0.0
            )

            summary = {
                "concurrency": concurrency,
                "trials": args.trials,
                "total_requests": total_requests,
                "throughput_mean_rps": (
                    throughput_mean
                ),
                "throughput_sd_rps": (
                    throughput_sd
                ),
                "mean_latency_ms": (
                    mean_or_nan(all_latencies)
                ),
                "p95_latency_ms": (
                    percentile(
                        all_latencies,
                        95.0,
                    )
                ),
                "success_rate_pct": success_rate,
                "server_cpu_mean_pct": (
                    mean_or_nan(
                        server_cpu_values
                    )
                ),
                "server_rss_mean_mib": (
                    mean_or_nan(
                        server_rss_values
                    )
                ),
                "server_rss_peak_mib": (
                    max(server_rss_peaks)
                ),
                "opa_cpu_mean_pct": (
                    mean_or_nan(
                        opa_cpu_values
                    )
                ),
                "opa_memory_mean_mib": (
                    mean_or_nan(
                        opa_memory_values
                    )
                ),
                "opa_memory_peak_mib": (
                    max(opa_memory_peaks)
                ),
                "failed_requests": total_failed,
            }

            summary_rows.append(summary)

            print(
                "  summary: "
                f"throughput={throughput_mean:.1f} req/s, "
                f"mean={summary['mean_latency_ms']:.2f} ms, "
                f"p95={summary['p95_latency_ms']:.2f} ms, "
                f"server CPU={summary['server_cpu_mean_pct']:.1f}%, "
                f"server RSS={summary['server_rss_mean_mib']:.1f} MiB, "
                f"OPA CPU={summary['opa_cpu_mean_pct']:.1f}%, "
                f"OPA memory={summary['opa_memory_mean_mib']:.1f} MiB, "
                f"success={success_rate:.2f}%"
            )
            print()

        trial_fields = [
            "concurrency",
            "trial",
            "requests",
            "elapsed_seconds",
            "throughput_rps",
            "mean_latency_ms",
            "p95_latency_ms",
            "success_rate_pct",
            "server_cpu_mean_pct",
            "server_rss_mean_mib",
            "server_rss_peak_mib",
            "opa_cpu_mean_pct",
            "opa_memory_mean_mib",
            "opa_memory_peak_mib",
            "failed_requests",
        ]

        summary_fields = [
            "concurrency",
            "trials",
            "total_requests",
            "throughput_mean_rps",
            "throughput_sd_rps",
            "mean_latency_ms",
            "p95_latency_ms",
            "success_rate_pct",
            "server_cpu_mean_pct",
            "server_rss_mean_mib",
            "server_rss_peak_mib",
            "opa_cpu_mean_pct",
            "opa_memory_mean_mib",
            "opa_memory_peak_mib",
            "failed_requests",
        ]

        write_csv(
            args.trials_output,
            trial_rows,
            trial_fields,
        )

        write_csv(
            args.output,
            summary_rows,
            summary_fields,
        )

        print(
            f"Summary written to: {args.output}"
        )
        print(
            "Trial results written to: "
            f"{args.trials_output}"
        )

        if any(
            row["failed_requests"] != 0
            for row in summary_rows
        ):
            raise SystemExit(
                "WARNING: one or more authorization "
                "requests failed; inspect results before "
                "using them in the manuscript."
            )

    finally:
        if server_process.is_alive():
            server_process.terminate()
            server_process.join(timeout=5.0)

        if server_process.is_alive():
            server_process.kill()
            server_process.join(timeout=5.0)


if __name__ == "__main__":
    main()
