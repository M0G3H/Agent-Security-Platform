import argparse
import os
import socket
import sys
import uuid
from threading import Event, Thread

from . import engine_runner
from .job_service import JobExecutionService
from .worker import JobWorker
from ..repositories import (
    create_findings,
    get_job,
    update_job_status,
    register_worker,
    heartbeat_worker,
    unregister_worker,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute one queued AI Security Platform job."
    )
    parser.add_argument(
        "--job-id",
        help="Execute only this exact queued job ID.",
    )
    args = parser.parse_args([] if argv is None else argv)

    service = JobExecutionService(
        runner=engine_runner,
        get_job=get_job,
        update_job_status=update_job_status,
        create_findings=create_findings,
    )
    worker = JobWorker(service)

    worker_id = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex}"
    stop_event = Event()

    def heartbeat_loop() -> None:
        while not stop_event.wait(5):
            try:
                heartbeat_worker(worker_id)
            except Exception as exc:
                print(
                    f"Worker heartbeat failed: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )

    try:
        register_worker(worker_id, socket.gethostname(), os.getpid())
    except Exception as exc:
        print(
            f"Worker registration failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1

    heartbeat_thread = Thread(target=heartbeat_loop, daemon=True)
    heartbeat_thread.start()

    try:
        result = (
            worker.run_job(args.job_id)
            if args.job_id
            else worker.run_once()
        )
    except Exception as exc:
        print(
            f"Worker could not claim a job: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1
    finally:
        stop_event.set()
        heartbeat_thread.join(timeout=2)

        try:
            unregister_worker(worker_id)
        except Exception as exc:
            print(
                f"Worker cleanup failed: {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )

    if result is None:
        if args.job_id:
            print(f"Job was not claimable: {args.job_id}")
        else:
            print("No queued supported engine jobs.")
        return 0

    print(f"Engine: {result.engine}")
    print(f"Status: {result.status}")
    print(f"Findings: {len(result.findings)}")

    for error in result.errors:
        print(f"Error: {error}", file=sys.stderr)

    return 0 if result.status == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
