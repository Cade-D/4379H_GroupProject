#!/usr/bin/env python3
"""Run real RFB connections through disposable SSH forwards in an isolated lab."""

import argparse
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import uuid

from audit_terrapin import audit, parse_log
from run_terrapin_lab import OLD_SERVER, ROOT, docker, ensure_image


def emit(message: str, **fields: object) -> None:
    print(json.dumps({"message": message, **fields}), flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run an isolated VNC-over-SSH negotiation demo.")
    parser.add_argument("--output", type=Path, required=True, help="new directory for evidence")
    args = parser.parse_args()
    run_id = uuid.uuid4().hex[:12]
    network = f"terrapin-vnc-{run_id}"
    image = f"terrapin-vnc-lab:{run_id}"
    containers: list[str] = []
    network_created = False
    image_built = False
    try:
        args.output.mkdir(parents=True, exist_ok=False)
        emit("Building the isolated VNC and SSH lab. The first build may take several minutes.")
        ensure_image(OLD_SERVER, "--target", "openssh-server")
        docker("build", "-f", str(ROOT / "lab" / "vnc" / "Dockerfile"), "-t", image, str(ROOT))
        image_built = True
        image_id = docker("image", "inspect", "--format", "{{.Id}}", image).stdout.strip()
        (args.output / "metadata.json").write_text(json.dumps({
            "lab_image_id": image_id,
            "legacy_server_image_id": docker(
                "image", "inspect", "--format", "{{.Id}}", OLD_SERVER
            ).stdout.strip(),
        }, indent=2) + "\n", encoding="utf-8")
        docker("network", "create", "--internal", network)
        network_created = True
        server_command = (
            "Xvfb :91 -screen 0 640x480x24 -nolisten tcp >/tmp/xvfb.log 2>&1 & "
            "i=0; while [ ! -S /tmp/.X11-unix/X91 ]; do "
            "i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.1; done; "
            "x11vnc -display :91 -localhost -rfbport 5900 -nopw -forever -quiet "
            ">/tmp/vnc.log 2>&1 & "
            "/install/bin/ssh-keygen -q -t ed25519 -N '' -f /tmp/host_key && "
            "exec /install/sbin/sshd -D -e -p 22 -h /tmp/host_key "
            "-o PasswordAuthentication=no -o KbdInteractiveAuthentication=no "
            "-o PermitRootLogin=no -o AllowTcpForwarding=yes"
        )
        server = docker("run", "-d", "--network", network, "--network-alias", "vnc-server",
                        "--entrypoint", "/bin/sh", image, "-c", server_command).stdout.strip()
        containers.append(server)
        client = docker("run", "-d", "--network", network, "--entrypoint", "/bin/sh",
                        image, "-c", "exec tail -f /dev/null").stdout.strip()
        containers.append(client)
        docker("exec", client, "/install/bin/ssh-keygen", "-q", "-t", "ed25519",
               "-N", "", "-f", "/tmp/demo_key")
        public_key = docker("exec", client, "cat", "/tmp/demo_key.pub").stdout
        authorized = subprocess.run(
            ["docker", "exec", "-i", server, "/bin/sh", "-c",
             "mkdir -p /home/victim/.ssh && cat > /home/victim/.ssh/authorized_keys && "
             "chown -R victim:victim /home/victim/.ssh && chmod 700 /home/victim/.ssh && "
             "chmod 600 /home/victim/.ssh/authorized_keys"],
            input=public_key, capture_output=True, text=True, encoding="utf-8",
        )
        if authorized.returncode:
            raise RuntimeError(f"Could not configure disposable SSH key: {authorized.stderr.strip()}")
        docker("exec", server, "python3", "-c",
               "import socket, sys, time\n"
               "for attempt in range(80):\n"
               "    with socket.socket() as sock:\n"
               "        if sock.connect_ex(('127.0.0.1', 5900)) == 0:\n"
               "            sys.exit(0)\n"
               "    time.sleep(0.25)\n"
               "sys.exit('VNC server did not become ready')\n")
        emit("Started a real VNC server bound to the SSH server's loopback interface. "
             "No lab ports are published to the host.")

        for case, label, cipher, port, expected in (
            ("legacy-chacha", "Legacy SSH + ChaCha20", "chacha20-poly1305@openssh.com", 5901, 1),
            ("legacy-aes-ctr", "AES-256-CTR control", "aes256-ctr", 5902, 0),
        ):
            emit(f"{label}: opening an authenticated SSH local forward.")
            log_path = f"/tmp/{case}.ssh.log"
            docker("exec", "-d", client, "/install/bin/ssh", "-F", "/dev/null",
                   "-vvv", "-E", log_path, "-N", "-i", "/tmp/demo_key", "-c", cipher,
                   "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
                   "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10",
                   "-o", "ConnectionAttempts=20", "-o", "ExitOnForwardFailure=yes",
                   "-L", f"127.0.0.1:{port}:127.0.0.1:5900", "victim@vnc-server")
            probe = docker("exec", client, "python3", "/opt/vnc-probe.py", str(port), check=False)
            log_result = docker("exec", client, "cat", log_path, check=False)
            log = log_result.stdout
            (args.output / f"{case}.ssh.log").write_text(log, encoding="utf-8")
            if probe.returncode:
                raise RuntimeError(f"{label}: VNC probe failed: {probe.stderr.strip()}; "
                                   f"inspect {case}.ssh.log")
            try:
                rfb = json.loads(probe.stdout)
            except json.JSONDecodeError as error:
                raise RuntimeError(f"{label}: invalid VNC probe output: {error}") from error
            (args.output / f"{case}.rfb.json").write_text(json.dumps(rfb, indent=2) + "\n", encoding="utf-8")
            exchanges = parse_log(StringIO(log))
            report, status = audit(exchanges)
            (args.output / f"{case}.audit.txt").write_text(report + "\n", encoding="utf-8")
            forward_line = f"Connection to port {port} forwarding to 127.0.0.1 port 5900 requested."
            if (log_result.returncode or status != expected or not exchanges
                    or len(exchanges[0].directions) != 2
                    or any(value[0] != cipher for value in exchanges[0].directions.values())
                    or "Authenticated to vnc-server" not in log
                    or forward_line not in log or "direct-tcpip" not in log
                    or not isinstance(rfb, dict)
                    or rfb.get("protocol") != "RFB 003.008"
                    or not isinstance(rfb.get("framebuffer_bytes_received"), int)
                    or rfb["framebuffer_bytes_received"] <= 0):
                raise RuntimeError(f"{label}: tunnel, VNC framebuffer, or SSH audit validation failed; "
                                   f"inspect the saved evidence")
            verdict = next((line for line in report.splitlines() if line.startswith("Status:")), None)
            if verdict is None:
                raise RuntimeError(f"{label}: audit report has no status")
            tunnel_evidence = "\n".join(
                f"  SSH log line {number}: {line}"
                for number, line in enumerate(log.splitlines(), 1)
                if "Authenticated to vnc-server" in line or forward_line in line
                or "new direct-tcpip" in line
            )
            emit(f"{label}: real RFB handshake and framebuffer update received through the SSH forward.\n"
                 f"{json.dumps(rfb, indent=2)}\n\nTunnel evidence:\n{tunnel_evidence}\n\n{report}",
                 metadata={f"{label} verdict": verdict.removeprefix("Status: "),
                           f"{label} VNC": f"{rfb['protocol']}; {rfb['framebuffer_bytes_received']} framebuffer bytes"})
        emit("Both VNC-over-SSH connections completed. No attack was performed.")
        return 0
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        emit(f"VNC lab failed: {error}")
        return 1
    finally:
        cleanup_failed = False
        for container in containers:
            result = docker("rm", "-f", container, check=False)
            if result.returncode:
                cleanup_failed = True
                emit(f"Failed to remove lab container {container}: {result.stderr.strip()}")
        if network_created:
            result = docker("network", "rm", network, check=False)
            if result.returncode:
                cleanup_failed = True
                emit(f"Failed to remove lab network {network}: {result.stderr.strip()}")
        if image_built:
            result = docker("image", "rm", image, check=False)
            if result.returncode:
                cleanup_failed = True
                emit(f"Failed to remove lab image {image}: {result.stderr.strip()}")
        if cleanup_failed:
            return 1


if __name__ == "__main__":
    sys.exit(main())
