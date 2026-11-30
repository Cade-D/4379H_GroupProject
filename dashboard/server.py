#!/usr/bin/env python3
"""Local dashboard and JSONL event stream."""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Optional
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parent
MODES = ("run_a", "run_b")


def run_lab(mode: str) -> None:
    """Replace this placeholder with a fixed, trusted command for each mode."""
    raise NotImplementedError("No lab command is configured.")


def reject_nonfinite(value: str) -> None:
    raise ValueError(f"{value} is not valid JSON")


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], events_path: Path):
        super().__init__(address, DashboardHandler)
        self.events_path = events_path
        self.run_locks = {mode: threading.Lock() for mode in MODES}


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer

    def do_GET(self) -> None:
        host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get("Host") != host:
            self.send_error(403, "Invalid host")
            return
        target = urlsplit(self.path)
        if target.path == "/":
            self.serve_index()
        elif target.path == "/run":
            self.start_run(target.query, host)
        elif target.path == "/events":
            self.stream_events()
        else:
            self.send_error(404)

    def serve_index(self) -> None:
        try:
            content = (ROOT / "index.html").read_bytes()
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

    def start_run(self, query: str, host: str) -> None:
        origin = self.headers.get("Origin")
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if (self.headers.get("X-Lab-Action") != "start"
                or (origin is not None and origin != f"http://{host}")
                or (fetch_site is not None and fetch_site not in ("same-origin", "none"))):
            self.send_json(403, {"error": "Run requests must originate from the local dashboard."})
            return
        params = parse_qs(query, keep_blank_values=True)
        modes = params.get("mode", [])
        if set(params) != {"mode"} or len(modes) != 1 or modes[0] not in MODES:
            self.send_json(400, {"error": "mode must be run_a or run_b."})
            return
        mode = modes[0]
        lock = self.server.run_locks[mode]
        if not lock.acquire(blocking=False):
            self.send_json(409, {"error": "This run is already in progress."})
            return
        try:
            run_lab(mode)
        except NotImplementedError as error:
            self.send_json(501, {"error": str(error)})
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            self.log_error("Lab run %s failed: %s", mode, error)
            self.send_json(500, {"error": "Lab command failed; check the server log."})
        else:
            self.send_json(200, {"status": "completed", "mode": mode})
        finally:
            lock.release()

    def stream_events(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

        identity = None
        offset = 0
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
                        if current_identity != identity or stat.st_size < offset:
                            identity, offset = current_identity, 0
                        events.seek(offset)
                        while True:
                            line = events.readline()
                            if not line.endswith(b"\n"):
                                break
                            offset = events.tell()
                            event_id = f"{identity}:{offset}"
                            try:
                                value = json.loads(line.decode("utf-8"), parse_constant=reject_nonfinite)
                                if not isinstance(value, dict):
                                    raise ValueError("JSON event must be an object")
                            except (UnicodeError, json.JSONDecodeError, ValueError) as error:
                                self.log_error("Invalid event at byte %s: %s", offset, error)
                                self.write_event("stream-error", event_id,
                                                 {"error": f"Invalid JSON event ending at byte {offset}."})
                            else:
                                self.write_event(None, event_id, value)
                        last_error = None
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    raise
                except FileNotFoundError:
                    identity, offset = None, 0
                    last_error = None
                except OSError as error:
                    if str(error) != last_error:
                        self.log_error("Cannot read events file: %s", error)
                        self.write_event("stream-error", None, {"error": "Cannot read events file; check server log."})
                        last_error = str(error)
                now = time.monotonic()
                if now - last_keepalive >= 10:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    last_keepalive = now
                time.sleep(0.25)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def write_event(self, kind: Optional[str], event_id: Optional[str], value: dict) -> None:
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
