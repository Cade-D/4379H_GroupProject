import contextlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import struct
import threading
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "lab" / "vnc" / "probe.py"
spec = importlib.util.spec_from_file_location("vnc_probe", SCRIPT)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class VncProbeTests(unittest.TestCase):
    def test_completes_rfb_and_reads_framebuffer(self):
        client, server = socket.socketpair()
        received = []

        def serve():
            with server:
                server.sendall(b"RFB 003.")
                server.sendall(b"008\n")
                received.append(probe.read_exact(server, 12))
                server.sendall(b"\x01\x01")
                received.append(probe.read_exact(server, 1))
                server.sendall(b"\x00\x00\x00\x00")
                received.append(probe.read_exact(server, 1))
                server.sendall(struct.pack(">HH", 2, 2) + bytes([32]) + bytes(15)
                               + struct.pack(">I", 4) + b"test")
                received.append(probe.read_exact(server, 8))
                received.append(probe.read_exact(server, 10))
                server.sendall(b"\x00\x00\x00\x01" + struct.pack(">HHHHi", 0, 0, 2, 2, 0)
                               + bytes(16))

        thread = threading.Thread(target=serve)
        thread.start()
        output = io.StringIO()
        try:
            with patch.object(probe.socket, "create_connection", return_value=client), \
                 patch.object(probe.sys, "argv", ["probe", "5901"]), \
                 contextlib.redirect_stdout(output):
                probe.main()
        finally:
            thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(received, [
            b"RFB 003.008\n", b"\x01", b"\x01",
            struct.pack(">BBHi", 2, 0, 1, 0),
            struct.pack(">BBHHHH", 3, 0, 0, 0, 2, 2),
        ])
        result = json.loads(output.getvalue())
        self.assertEqual(result["framebuffer_bytes_received"], 16)
        self.assertEqual(result["desktop"], "test")

    def test_incomplete_frame_is_an_error(self):
        client, server = socket.socketpair()
        server.sendall(b"short")
        server.close()
        with client, self.assertRaisesRegex(RuntimeError, "closed the connection"):
            probe.read_exact(client, 12)


if __name__ == "__main__":
    unittest.main()
