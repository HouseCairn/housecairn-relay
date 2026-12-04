# SPDX-License-Identifier: AGPL-3.0-only
"""Container entry point: prepare the data directory, then run the relay.

Usage (the image's ENTRYPOINT is ``python -m relay_project.entrypoint``), modelled on the
entry point of the web application's image (HouseCairn/housecairn, its docs/adr/0015):

- ``run`` (default): check that the data directory is writable, apply the migrations, then
  start the application server (gunicorn) and the daily retention loop side by side and
  supervise them. If either stops, the other is stopped and the container exits; SIGTERM or
  SIGINT stops both cleanly.
- ``prune-loop``: run ``manage.py prune_relay`` now, then once a day, until stopped. Started
  by ``run``; the relay needs no cron of the host (docs/self-hosting.md).
- ``healthcheck``: exit 0 if ``GET /v1/info`` answers 200, 1 otherwise (the image's
  HEALTHCHECK).
- ``manage <command> [args]``: run a Django management command.

The relay signs nothing with ``SECRET_KEY`` (settings.py): unlike the web application, no key
file is written in the data directory.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import FrameType
from typing import NoReturn

SETTINGS_MODULE = "relay_project.settings"
PORT = 8000
WEB_WORKERS = 2
STOP_TIMEOUT = 20.0
# A snapshot is up to 50 MiB (RELAY_SNAPSHOT_BYTES): a phone on a slow network takes more
# than gunicorn's default 30 seconds to send it.
REQUEST_TIMEOUT = 120
PRUNE_INTERVAL = 24 * 60 * 60


def log(message: str) -> None:
    sys.stderr.write(f"housecairn-relay: {message}\n")
    sys.stderr.flush()


def files_dir() -> Path:
    """``RELAY_FILES_DIR``, read as the settings read it (the image sets ``/data/files``)."""
    raw = os.environ.get("RELAY_FILES_DIR", "").strip()
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parent.parent.parent / "data" / "files"


def sqlite_dir() -> Path | None:
    """The directory of the SQLite database, or None when ``DATABASE_URL`` is not SQLite."""
    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        return Path(__file__).resolve().parent.parent.parent / "data"
    if url.startswith("sqlite:////"):
        return Path(url.removeprefix("sqlite:///")).parent
    return None


def prepare_dir(path: Path) -> None:
    """Create a directory the relay writes to and fail early if it is not writable."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".write-test-{os.getpid()}"
        probe.write_bytes(b"")
        probe.unlink()
    except OSError as exc:
        raise SystemExit(
            f"housecairn-relay: {path} is not writable by user {os.getuid()}:{os.getgid()} "
            f"({exc.strerror}). Give that user ownership of the volume, for example: "
            "chown -R 10001:10001 <host directory>."
        ) from exc


def prepare_environment() -> None:
    """Settings module and data directories, for any command."""
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", SETTINGS_MODULE)
    # The database and the files are readable by the application user only.
    os.umask(0o077)
    database = sqlite_dir()
    if database is not None:
        prepare_dir(database)
    prepare_dir(files_dir())


def django_command(*args: str) -> list[str]:
    return [sys.executable, "-m", "django", *args]


def web_command() -> list[str]:
    return [
        sys.executable,
        "-m",
        "gunicorn",
        "relay_project.wsgi:application",
        f"--bind=0.0.0.0:{PORT}",
        f"--workers={WEB_WORKERS}",
        f"--timeout={REQUEST_TIMEOUT}",
        # Heartbeat files of the workers: in memory, the root file system is read-only.
        "--worker-tmp-dir=/dev/shm",
        # No runtime control interface: it would need a writable socket path.
        "--no-control-socket",
        # Errors only, as the relay's own logging (settings.py): an access log line holds
        # the path of a request, and with it a space or an invitation identifier.
        "--error-logfile=-",
        # The relay reads the address of a client from X-Forwarded-For with RELAY_PROXIES
        # (Django REST framework's NUM_PROXIES), never from gunicorn. No peer may mark a
        # request as HTTPS: the relay builds no absolute URL.
        "--forwarded-allow-ips=",
    ]


def prune_command() -> list[str]:
    return [sys.executable, "-m", "relay_project.entrypoint", "prune-loop"]


def exit_status(returncode: int) -> int:
    """Exit status of the container when a supervised process stopped by itself.

    Never 0, since the container stops although nobody asked; a process killed by a signal
    gives 128 + the signal number, as in a shell.
    """
    if returncode < 0:
        return 128 - returncode
    return returncode or 1


@dataclass
class Supervisor:
    """Run named commands side by side; stop all of them as soon as one stops."""

    commands: Sequence[tuple[str, Sequence[str]]]
    stop_timeout: float = STOP_TIMEOUT
    poll_interval: float = 0.2
    processes: dict[str, subprocess.Popen[bytes]] = field(default_factory=dict)
    stop_requested: bool = False

    def request_stop(self, signum: int, _frame: FrameType | None) -> None:
        if not self.stop_requested:
            log(f"received {signal.Signals(signum).name}, stopping")
        self.stop_requested = True

    def reap_orphans(self) -> None:
        """Collect exited processes that are not ours (re-parented to PID 1).

        Only looks without collecting (WNOWAIT) first, so the exit code of our own
        processes stays for ``Popen.poll``.
        """
        own = {proc.pid for proc in self.processes.values()}
        while True:
            try:
                info = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                return
            if info is None or info.si_pid in own:
                return
            os.waitpid(info.si_pid, 0)

    def run(self) -> int:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        for name, command in self.commands:
            self.processes[name] = subprocess.Popen(list(command))  # noqa: S603
        exit_code = 0
        while not self.stop_requested:
            finished = [(n, p) for n, p in self.processes.items() if p.poll() is not None]
            if finished:
                name, proc = finished[0]
                log(f"{name} exited with code {proc.returncode}, stopping the others")
                exit_code = exit_status(proc.returncode)
                break
            self.reap_orphans()
            time.sleep(self.poll_interval)
        self.stop_all()
        return exit_code

    def stop_all(self) -> None:
        running = [(n, p) for n, p in self.processes.items() if p.poll() is None]
        for _name, proc in running:
            proc.send_signal(signal.SIGTERM)
        deadline = time.monotonic() + self.stop_timeout
        for name, proc in running:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                log(f"{name} did not stop within {self.stop_timeout:g} s, killing it")
                proc.kill()
                proc.wait()


def migrate() -> None:
    log("applying database migrations")
    result = subprocess.run(django_command("migrate", "--noinput"), check=False)  # noqa: S603
    if result.returncode != 0:
        raise SystemExit(f"housecairn-relay: migrations failed (exit code {result.returncode}).")


def check_settings() -> None:
    """Reads the settings once before anything starts: settings the relay refuses (the test
    mode with production settings, housecairn_relay/testmode.py) stop the container here,
    with their reason on one line."""
    from django.core.exceptions import ImproperlyConfigured

    try:
        from relay_project import settings  # noqa: F401 -- read for its checks only
    except ImproperlyConfigured as exc:
        raise SystemExit(f"housecairn-relay: refused to start: {exc}") from None


def command_run() -> int:
    prepare_environment()
    check_settings()
    migrate()
    supervisor = Supervisor(
        [("application server", web_command()), ("retention loop", prune_command())]
    )
    log("starting the application server and the retention loop")
    return supervisor.run()


@dataclass
class PruneLoop:
    """``prune_relay`` now, then every ``interval`` seconds, until SIGTERM or SIGINT."""

    interval: float = PRUNE_INTERVAL
    stop_requested: bool = False

    def request_stop(self, _signum: int, _frame: FrameType | None) -> None:
        self.stop_requested = True

    def run(self) -> int:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        while not self.stop_requested:
            result = subprocess.run(django_command("prune_relay"), check=False)  # noqa: S603
            if result.returncode != 0:
                # Logged and tried again the next day: a failed retention run loses nothing,
                # it only keeps data one day longer.
                log(f"prune_relay failed (exit code {result.returncode})")
            deadline = time.monotonic() + self.interval
            while not self.stop_requested and time.monotonic() < deadline:
                time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
        return 0


def command_prune_loop() -> int:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", SETTINGS_MODULE)
    return PruneLoop().run()


def health_host(allowed_hosts: str) -> str:
    """A host name the relay accepts, for the Host header of the probe."""
    for entry in (h.strip() for h in allowed_hosts.split(",")):
        if not entry or entry == "*":
            continue
        return entry.lstrip(".")
    return "localhost"


def command_healthcheck(timeout: float = 4.0) -> int:
    request = urllib.request.Request(
        f"http://127.0.0.1:{PORT}/v1/info",
        headers={"Host": health_host(os.environ.get("ALLOWED_HOSTS", ""))},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            body = json.loads(response.read())
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log(f"unhealthy: {exc}")
        return 1
    if not isinstance(body, dict) or 1 not in body.get("protocols", []):
        log(f"unhealthy: {body}")
        return 1
    return 0


def command_manage(args: Sequence[str]) -> NoReturn:
    prepare_environment()
    command = django_command(*args)
    os.execv(command[0], command)  # noqa: S606 - replaces this process, no shell


USAGE = "usage: python -m relay_project.entrypoint [run | healthcheck | manage <command>]"


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    command = args.pop(0) if args else "run"
    if command == "run" and not args:
        return command_run()
    if command == "prune-loop" and not args:
        return command_prune_loop()
    if command == "healthcheck" and not args:
        return command_healthcheck()
    if command == "manage" and args:
        command_manage(args)
    sys.stderr.write(USAGE + "\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
