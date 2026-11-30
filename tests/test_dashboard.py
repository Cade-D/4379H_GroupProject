import http.client
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "dashboard" / "server.py"
spec = importlib.util.spec_from_file_location("dashboard_server", SCRIPT)
dashboard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dashboard)


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.events = Path(self.directory.name) / "events.jsonl"
        self.server = dashboard.DashboardServer(("127.0.0.1", 0), self.events)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.connections = []

    def tearDown(self):
        for connection in self.connections:
            connection.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.directory.cleanup()

    def connect(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        self.connections.append(connection)
        return connection

    def request(self, path, headers=None):
        connection = self.connect()
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read()

    def read_event(self, response):
        event = {}
        while True:
            line = response.readline()
            if not line:
                self.fail("Event stream ended unexpectedly")
            line = line.decode("utf-8").rstrip("\r\n")
            if not line:
                if "data" in event:
                    return event
                continue
            if line.startswith(":"):
                continue
            key, _, value = line.partition(":")
            event[key] = value.lstrip()

    def test_index_and_local_host_validation(self):
        status, page = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Run comparison", page)
        self.assertIn(b"Legacy + ChaCha20", page)
        self.assertIn(b"Strict KEX / AES-CTR", page)
        self.assertIn(b"VNC over SSH", page)
        self.assertIn(b"Run VNC experiment", page)
        self.assertEqual(self.request("/visualizer")[0], 200)
        status, _ = self.request("/", {"Host": "example.com"})
        self.assertEqual(status, 403)

    def test_run_validation_and_busy_comparison(self):
        for path, headers, expected in (
            ("/run", {}, 403),
            ("/run", {"X-Lab-Action": "start", "Origin": "https://example.com"}, 403),
            ("/run", {"X-Lab-Action": "start", "Sec-Fetch-Site": "cross-site"}, 403),
            ("/run?mode=other", {"X-Lab-Action": "start"}, 400),
            ("/run?mode=run_a&mode=run_b", {"X-Lab-Action": "start"}, 400),
        ):
            with self.subTest(path=path, headers=headers):
                self.assertEqual(self.request(path, headers)[0], expected)
        with patch.object(dashboard, "run_lab") as run:
            self.assertEqual(self.request("/run", {"X-Lab-Action": "start"})[0], 200)
            run.assert_called_once_with(self.events)
        with self.server.run_lock:
            self.assertEqual(self.request("/run", {"X-Lab-Action": "start"})[0], 409)
            self.assertEqual(self.request("/run-vnc", {"X-Lab-Action": "start"})[0], 409)
        self.assertEqual(self.request("/run-vnc", {})[0], 403)
        self.assertEqual(self.request("/run-vnc?mode=other", {"X-Lab-Action": "start"})[0], 400)

    def test_vnc_lab_streams_evidence_and_completion(self):
        script = Path(self.directory.name) / "fake_vnc_lab.py"
        script.write_text(
            "import json\n"
            "print(json.dumps({'message': 'RFB framebuffer received', "
            "'metadata': {'Verdict': 'POTENTIALLY VULNERABLE'}}), flush=True)\n",
            encoding="utf-8",
        )
        with patch.object(dashboard, "VNC_LAB_SCRIPT", script), \
             patch.object(dashboard, "RESULTS_ROOT", Path(self.directory.name)):
            self.assertEqual(self.request("/run-vnc", {"X-Lab-Action": "start"})[0], 200)
        events = [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(all(event["mode"] == "vnc" for event in events))
        self.assertEqual(events[0]["status"], "running")
        self.assertEqual(events[1]["metadata"]["Verdict"], "POTENTIALLY VULNERABLE")
        self.assertEqual(events[-1]["status"], "completed")

    def test_vnc_lab_failure_is_visible(self):
        script = Path(self.directory.name) / "failed_vnc_lab.py"
        script.write_text("import sys\nprint('VNC startup failed', flush=True)\nsys.exit(1)\n", encoding="utf-8")
        with patch.object(dashboard, "VNC_LAB_SCRIPT", script), \
             patch.object(dashboard, "RESULTS_ROOT", Path(self.directory.name)):
            status, _ = self.request("/run-vnc", {"X-Lab-Action": "start"})
        self.assertEqual(status, 500)
        events = [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any("VNC startup failed" in event["message"] for event in events))
        self.assertEqual(events[-1]["status"], "error")

    def test_run_streams_four_reports_and_scanner_results(self):
        script = Path(self.directory.name) / "fake_lab.py"
        script.write_text(
            "import json, pathlib, sys\n"
            "out = pathlib.Path(sys.argv[-1]); out.mkdir()\n"
            "for server in ('legacy', 'patched'):\n"
            "    (out / ('scanner-' + server + '.json')).write_text(json.dumps({'server': server}))\n"
            "for case in " + repr(tuple(dashboard.CASES)) + ":\n"
            "    print('Capturing ' + case + '...', flush=True)\n"
            "    (out / (case + '.audit.txt')).write_text('Status: test verdict\\nEvidence: test line\\n')\n"
            "    print('  Audit exit 0 (expected 0); authentication intentionally denied.', flush=True)\n",
            encoding="utf-8",
        )
        with patch.object(dashboard, "LAB_SCRIPT", script), \
             patch.object(dashboard, "RESULTS_ROOT", Path(self.directory.name)):
            self.assertEqual(self.request("/run", {"X-Lab-Action": "start"})[0], 200)
        events = [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(sum(event.get("reset") is True for event in events), 2)
        for case, (mode, label) in dashboard.CASES.items():
            matches = [event for event in events if label in event.get("metadata", {})]
            self.assertEqual(len(matches), 1, case)
            self.assertEqual(matches[0]["mode"], mode)
            self.assertIn("Evidence: test line", matches[0]["message"])
        self.assertEqual(sum("Scanner result for" in event["message"] for event in events), 2)
        self.assertEqual(sum(event.get("status") == "completed" for event in events), 2)

    def test_failed_lab_is_visible_in_both_columns(self):
        script = Path(self.directory.name) / "failed_lab.py"
        script.write_text("import sys\nprint('Docker unavailable', flush=True)\nsys.exit(1)\n", encoding="utf-8")
        with patch.object(dashboard, "LAB_SCRIPT", script), \
             patch.object(dashboard, "RESULTS_ROOT", Path(self.directory.name)):
            status, body = self.request("/run", {"X-Lab-Action": "start"})
        self.assertEqual(status, 500)
        self.assertIn("exited with code 1", json.loads(body)["error"])
        events = [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(sum(event.get("status") == "error" for event in events), 2)
        self.assertTrue(any("Docker unavailable" in event["message"] for event in events))

    def test_streams_complete_json_lines_and_resumes(self):
        first = {"mode": "run_a", "source": "observed", "message": "first"}
        second = {"mode": "run_b", "source": "illustrative", "message": "second"}
        self.events.write_text(json.dumps(first) + "\n", encoding="utf-8")
        connection = self.connect()
        connection.request("GET", "/events")
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        event = self.read_event(response)
        self.assertEqual(json.loads(event["data"]), first)
        resume_id = event["id"]
        encoded = json.dumps(second)
        with self.events.open("a", encoding="utf-8") as output:
            output.write(encoded[:10])
            output.flush()
        time.sleep(0.4)
        with self.events.open("a", encoding="utf-8") as output:
            output.write(encoded[10:] + "\n")
        event = self.read_event(response)
        self.assertEqual(json.loads(event["data"]), second)

        resumed = self.connect()
        resumed.request("GET", "/events", headers={"Last-Event-ID": resume_id})
        resumed_response = resumed.getresponse()
        self.assertEqual(json.loads(self.read_event(resumed_response)["data"]), second)

    def test_stream_reports_invalid_lines_and_continues(self):
        self.events.write_text(
            'not json\n{"value":NaN}\n{"mode":"run_a","message":"valid"}\n', encoding="utf-8"
        )
        connection = self.connect()
        connection.request("GET", "/events")
        response = connection.getresponse()
        invalid = self.read_event(response)
        self.assertEqual(invalid["event"], "stream-error")
        self.assertIn("Invalid JSON", json.loads(invalid["data"])["error"])
        self.assertEqual(self.read_event(response)["event"], "stream-error")
        self.assertEqual(json.loads(self.read_event(response)["data"])["message"], "valid")

    def test_waits_for_missing_file(self):
        connection = self.connect()
        connection.request("GET", "/events")
        response = connection.getresponse()
        self.events.write_text('{"mode":"run_b","message":"created"}\n', encoding="utf-8")
        self.assertEqual(json.loads(self.read_event(response)["data"])["message"], "created")


if __name__ == "__main__":
    unittest.main()
