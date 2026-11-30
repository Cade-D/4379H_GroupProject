#!/usr/bin/env python3
"""Local dashboard and JSONL event stream."""

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Optional
from urllib.parse import parse_qs, urlsplit
import uuid


ROOT = Path(__file__).resolve().parent
MODES = ("run_a", "run_b")
LAB_SCRIPT = ROOT.parent / "scripts" / "run_terrapin_lab.py"
VNC_LAB_SCRIPT = ROOT.parent / "scripts" / "run_vnc_lab.py"
RESULTS_ROOT = ROOT.parent
CASES = {
    "patched-client-patched-server": ("run_b", "Patched client + patched server"),
    "patched-client-legacy-server": ("run_a", "Patched client + legacy server"),
    "legacy-client-patched-server": ("run_a", "Legacy client + patched server"),
    "patched-client-legacy-server-aes-ctr": ("run_b", "Legacy server + AES-256-CTR"),
}


def write_event(path: Path, mode: str, message: str, **fields: object) -> None:
    event = {"mode": mode, "source": "observed",
             "timestamp": datetime.now(timezone.utc).isoformat(), "message": message, **fields}
    with path.open("a", encoding="utf-8") as output:
        output.write(json.dumps(event, ensure_ascii=True) + "\n")


def run_lab(events_path: Path) -> None:
    """Run the fixed comparison command and stream its validated reports."""
    output = RESULTS_ROOT / f"terrapin-lab-results-{uuid.uuid4().hex[:12]}"
    for mode in MODES:
        write_event(events_path, mode, "Starting isolated SSH comparison.",
                    status="running", reset=True, metadata={"Results directory": str(output)})

    current_case = None
    completed = set()
    try:
        with subprocess.Popen(
            [sys.executable, "-u", str(LAB_SCRIPT), "--output", str(output)],
            cwd=ROOT.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        ) as process:
            assert process.stdout is not None
            try:
                for line in process.stdout:
                    message = line.strip()
                    if not message:
                        continue
                    if message.startswith("Capturing "):
                        current_case = message.removeprefix("Capturing ").removesuffix("...")
                    for mode in MODES:
                        write_event(events_path, mode, message)
                    if message.startswith("Audit exit ") and current_case in CASES:
                        mode, label = CASES[current_case]
                        report = (output / f"{current_case}.audit.txt").read_text(encoding="utf-8")
                        verdict = next((line for line in report.splitlines() if line.startswith("Status:")), None)
                        if verdict is None:
                            raise RuntimeError(f"Missing status in {current_case} audit report")
                        write_event(events_path, mode, f"{label}\n{report}",
                                    metadata={label: verdict.removeprefix("Status: ")})
                        completed.add(current_case)
                        current_case = None
            except (OSError, RuntimeError):
                # Let the lab finish its own Docker cleanup even if displaying
                # a report fails, while draining the pipe to avoid blocking it.
                for _ in process.stdout:
                    pass
                raise
            returncode = process.wait()
        if returncode:
            raise RuntimeError(f"Lab exited with code {returncode}; see the progress messages above.")
        if completed != set(CASES):
            raise RuntimeError("Lab completed without all four audit reports.")
        for server, mode in (("legacy", "run_a"), ("patched", "run_b")):
            scan = json.loads((output / f"scanner-{server}.json").read_text(encoding="utf-8"))
            write_event(events_path, mode, f"Scanner result for {server} server:\n"
                        + json.dumps(scan, indent=2))
        for mode in MODES:
            write_event(events_path, mode, "Comparison complete. Reports and logs are saved.",
                        status="completed")
    except (OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        for mode in MODES:
            write_event(events_path, mode, f"Comparison failed: {error}", status="error")
        raise


def run_vnc_lab(events_path: Path) -> None:
    output = RESULTS_ROOT / f"terrapin-lab-results-vnc-{uuid.uuid4().hex[:12]}"
    write_event(events_path, "vnc", "Starting isolated VNC-over-SSH experiment.",
                status="running", reset=True, metadata={"Results directory": str(output)})
    try:
        with subprocess.Popen(
            [sys.executable, "-u", str(VNC_LAB_SCRIPT), "--output", str(output)],
            cwd=ROOT.parent, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
        ) as process:
            assert process.stdout is not None
            try:
                for line in process.stdout:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        event = {"message": line}
                    if not isinstance(event, dict) or not isinstance(event.get("message"), str):
                        raise RuntimeError("Invalid VNC lab progress event")
                    metadata = event.get("metadata", {})
                    if not isinstance(metadata, dict):
                        raise RuntimeError("Invalid VNC lab event metadata")
                    write_event(events_path, "vnc", event["message"], metadata=metadata)
            except (OSError, RuntimeError):
                for _ in process.stdout:
                    pass
                raise
            returncode = process.wait()
        if returncode:
            raise RuntimeError(f"VNC lab exited with code {returncode}; see the timeline.")
        write_event(events_path, "vnc", "VNC experiment complete. Evidence saved.",
                    status="completed")
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        write_event(events_path, "vnc", f"VNC experiment failed: {error}", status="error")
        raise


def reject_nonfinite(value: str) -> None:
    """Reject Python's nonstandard NaN/Infinity JSON extensions."""
    raise ValueError(f"{value} is not valid JSON")


class DashboardServer(ThreadingHTTPServer):
    """Serve long-lived event streams and run requests on separate threads."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], events_path: Path):
        super().__init__(address, DashboardHandler)
        self.events_path = events_path
        self.run_lock = threading.Lock()


class DashboardHandler(BaseHTTPRequestHandler):
    """Route the local dashboard, fixed-mode run requests, and SSE connections."""

    server: DashboardServer

    def do_GET(self) -> None:
        # Reject alternate Host names, including DNS-rebinding attempts.
        host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != host:
            self.send_error(403, "Invalid host")
            return
        target = urlsplit(self.path)
        if target.path == "/":
            self.serve_html(ROOT / "index.html")
        elif target.path == "/visualizer":
            self.serve_html(ROOT.parent / "terrapin-visualizer.html")
        elif target.path in ("/run", "/run-vnc"):
            self.start_run(target.query, host, target.path == "/run-vnc")
        elif target.path == "/events":
            self.stream_events()
        else:
            self.send_error(404)

    def serve_html(self, path: Path) -> None:
        try:
            content = path.read_bytes()
        except OSError as error:
            self.log_error("Cannot read dashboard: %s", error)
            self.send_error(500, "Cannot read dashboard")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, status: int, data: dict) -> None:
        content = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def start_run(self, query: str, host: str, vnc: bool) -> None:
        # A custom header and browser origin checks restrict cross-site
        # requests; they are not authentication against local processes.
        origin = self.headers.get("Origin")
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if (self.headers.get("X-Lab-Action") != "start"
                or (origin is not None and origin != f"http://{host}")
                or (fetch_site is not None and fetch_site not in ("same-origin", "none"))):
            self.send_json(403, {"error": "Run requests must originate from the local dashboard."})
            return
        params = parse_qs(query, keep_blank_values=True)
        if params:
            self.send_json(400, {"error": "This comparison does not accept parameters."})
            return
        lock = self.server.run_lock
        if not lock.acquire(blocking=False):
            self.send_json(409, {"error": "A comparison is already in progress."})
            return
        try:
            if vnc:
                run_vnc_lab(self.server.events_path)
            else:
                run_lab(self.server.events_path)
        except (OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as error:
            self.log_error("Lab comparison failed: %s", error)
            self.send_json(500, {"error": f"Lab comparison failed: {error}"})
        else:
            self.send_json(200, {"status": "completed"})
        finally:
            lock.release()

    def stream_events(self) -> None:
        """Replay complete JSONL records, then follow appended records."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

        identity = None
        offset = 0
        # Event IDs carry file identity and byte offset so browser reconnects
        # can resume without replaying records from the same file.
        previous = self.headers.get("Last-Event-ID", "")
        try:
            previous_identity, previous_offset = previous.rsplit(":", 1)
            offset = max(0, int(previous_offset))
            identity = previous_identity
        except ValueError:
            pass
        last_keepalive = 0.0
        last_error = None
        try:
            while True:
                try:
                    with self.server.events_path.open("rb") as events:
                        stat = os.fstat(events.fileno())
                        current_identity = f"{stat.st_dev:x}-{stat.st_ino:x}"
                        # Start over when a different file appears or the
                        # current file shrinks below the saved offset.
                        if current_identity != identity or stat.st_size < offset:
                            identity, offset = current_identity, 0
                        events.seek(offset)
                        while True:
                            line = events.readline()
                            # Leave the offset unchanged until the producer
                            # finishes a record with a newline.
                            if not line.endswith(b"\n"):
                                break
                            offset = events.tell()
                            event_id = f"{identity}:{offset}"
                            try:
                                value = json.loads(line.decode("utf-8"), parse_constant=reject_nonfinite)
                                if not isinstance(value, dict):
                                    raise ValueError("JSON event must be an object")
                            except (UnicodeError, json.JSONDecodeError, ValueError) as error:
                                # Send an error with the consumed offset so an
                                # invalid line does not block later records.
                                self.log_error("Invalid event at byte %s: %s", offset, error)
                                self.write_event("stream-error", event_id,
                                                 {"error": f"Invalid JSON event ending at byte {offset}."})
                            else:
                                self.write_event(None, event_id, value)
                        last_error = None
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    raise
                except FileNotFoundError:
                    # The writer may create the event file after the browser
                    # connects; poll until it appears.
                    identity, offset = None, 0
                    last_error = None
                except OSError as error:
                    if str(error) != last_error:
                        self.log_error("Cannot read events file: %s", error)
                        self.write_event("stream-error", None, {"error": "Cannot read events file; check server log."})
                        last_error = str(error)
                now = time.monotonic()
                # SSE comments keep an idle connection alive without creating
                # a dashboard event.
                if now - last_keepalive >= 10:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    last_keepalive = now
                time.sleep(0.25)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def write_event(self, kind: Optional[str], event_id: Optional[str], value: dict) -> None:
        """Encode one SSE frame; a blank line terminates the frame."""
        fields = []
        if kind:
            fields.append(f"event: {kind}")
        if event_id:
            fields.append(f"id: {event_id}")
        fields.append(f"data: {json.dumps(value, ensure_ascii=True)}")
        self.wfile.write(("\n".join(fields) + "\n\n").encode("utf-8"))
        self.wfile.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the local lab dashboard.")
    parser.add_argument("--port", type=int, default=8765, help="localhost port (default: 8765)")
    args = parser.parse_args()
    server = DashboardServer(("127.0.0.1", args.port), ROOT / "events.jsonl")
    print(f"Dashboard: http://127.0.0.1:{server.server_port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
