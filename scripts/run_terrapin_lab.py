#!/usr/bin/env python3
"""Run isolated SSH negotiation experiments and the Terrapin scanner."""

import argparse
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

from audit_terrapin import audit, parse_log


ROOT = Path(__file__).resolve().parents[1]
OLD_SERVER = "terrapin-artifacts/openssh-server:9.5p1"
OLD_CLIENT = "terrapin-artifacts/openssh-client:9.5p1"
SCANNER = "ghcr.io/rub-nds/terrapin-scanner:latest"


def docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run Docker without a shell and expose failures unless explicitly probed."""
    result = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8")
    if check and result.returncode:
        raise RuntimeError(f"docker {' '.join(args)} failed:\n{result.stderr.strip()}")
    return result


def ensure_image(image: str, *build_args: str) -> None:
    """Build a legacy OpenSSH image only when its expected tag is absent."""
    if docker("image", "inspect", image, check=False).returncode:
        print(f"Building {image}...", flush=True)
        docker("build", *build_args, "-t", image, str(ROOT / "impl" / "openssh"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run an isolated, non-exploit Terrapin comparison lab.")
    parser.add_argument("--output", type=Path, default=Path("terrapin-lab-results"),
                        help="new directory for logs and reports (must not already exist)")
    args = parser.parse_args()
    containers: list[str] = []
    # Per-run names allow this lab to clean up its own network and image
    # without removing another run's resources.
    run_id = uuid.uuid4().hex[:12]
    network = f"terrapin-audit-{run_id}"
    patched = f"terrapin-audit-lab-patched:{run_id}"
    network_created = False
    patched_built = False
    try:
        args.output.mkdir(parents=True, exist_ok=False)
        print(f"Writing results to {args.output.resolve()}", flush=True)
        ensure_image(OLD_SERVER, "--target", "openssh-server")
        ensure_image(OLD_CLIENT, "--target", "openssh-client")
        print(f"Building {patched}...", flush=True)
        docker("build", "-t", patched, str(ROOT / "lab"))
        patched_built = True
        if docker("image", "inspect", SCANNER, check=False).returncode:
            print(f"Pulling {SCANNER}...", flush=True)
            docker("pull", SCANNER)

        # No host ports are published; SSH services communicate inside this
        # internal Docker network only.
        docker("network", "create", "--internal", network)
        network_created = True
        for alias, image, options, extra in (
            # Generate an ephemeral host key instead of relying on the
            # historical artifact's bundled key.
            ("legacy", OLD_SERVER, ("--entrypoint", "/bin/sh"),
             ("-c", '/install/bin/ssh-keygen -q -t ed25519 -N "" -f /tmp/lab_host_key'
              ' && exec /install/sbin/sshd -D -e -p 22 -h /tmp/lab_host_key')),
            ("patched", patched, (), ()),
        ):
            result = docker("run", "-d", "--network", network, "--network-alias", alias,
                            *options, image, *extra)
            containers.append(result.stdout.strip())

        # Record image IDs and actual client versions because image tags can
        # change between runs.
        metadata = {}
        for image in (OLD_SERVER, OLD_CLIENT, patched, SCANNER):
            metadata[image] = docker("image", "inspect", "--format", "{{.Id}}", image).stdout.strip()
        for label, image, entrypoint in (
            ("patched_client_version", patched, "/usr/bin/ssh"),
            ("legacy_client_version", OLD_CLIENT, "/install/bin/ssh"),
        ):
            version = docker("run", "--rm", "--network", network, "--entrypoint", entrypoint,
                             image, "-V")
            metadata[label] = (version.stdout + version.stderr).strip()
        (args.output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")

        for server in ("legacy", "patched"):
            print(f"Scanning {server} server...", flush=True)
            # A newly started sshd may not yet be accepting connections.
            for attempt in range(10):
                result = docker("run", "--rm", "--network", network, SCANNER,
                                "--connect", f"{server}:22", "--json", check=False)
                if result.returncode == 0:
                    break
                if attempt < 9:
                    time.sleep(1)
            if result.returncode:
                server_index = 0 if server == "legacy" else 1
                server_logs = docker("logs", containers[server_index], check=False)
                raise RuntimeError(f"Scanner failed for {server}:\n{result.stderr.strip()}\n"
                                   f"Server logs:\n{server_logs.stderr.strip()}")
            try:
                scan = json.loads(result.stdout)
            except json.JSONDecodeError as error:
                raise RuntimeError(f"Invalid scanner JSON for {server}: {error}") from error
            (args.output / f"scanner-{server}.json").write_text(
                json.dumps(scan, indent=2) + "\n", encoding="utf-8")
            expected_strict = server == "patched"
            if (not isinstance(scan, dict) or scan.get("SupportsChaCha20") is not True
                    or scan.get("SupportsStrictKex") is not expected_strict
                    or scan.get("Vulnerable") is not (not expected_strict)):
                raise RuntimeError(f"Unexpected scanner result for {server}; inspect scanner-{server}.json")

        # Compare both patched/legacy directions and a safe-cipher control.
        # The scanner checks endpoint support; the auditor checks negotiation.
        cases = (
            ("patched-client-patched-server", patched, "/usr/bin/ssh", "patched",
             "chacha20-poly1305@openssh.com", 0),
            ("patched-client-legacy-server", patched, "/usr/bin/ssh", "legacy",
             "chacha20-poly1305@openssh.com", 1),
            ("legacy-client-patched-server", OLD_CLIENT, "/install/bin/ssh", "patched",
             "chacha20-poly1305@openssh.com", 1),
            ("patched-client-legacy-server-aes-ctr", patched, "/usr/bin/ssh", "legacy",
             "aes256-ctr", 0),
        )
        for name, image, entrypoint, server, cipher, expected in cases:
            print(f"Capturing {name}...", flush=True)
            # Authentication is deliberately denied after key exchange.
            # Host-key verification is disabled only for these disposable peers.
            result = docker("run", "--rm", "--network", network, "--entrypoint", entrypoint,
                            image, "-F", "/dev/null", "-vvv", "-c", cipher,
                            "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
                            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                            "-o", "ConnectTimeout=10", f"victim@{server}", "true", check=False)
            log = result.stderr
            (args.output / f"{name}.log").write_text(log, encoding="utf-8")
            exchanges = parse_log(StringIO(log))
            report, status = audit(exchanges)
            (args.output / f"{name}.audit.txt").write_text(report + "\n", encoding="utf-8")
            # A denied login is expected, but it does not by itself prove
            # that the intended handshake or cipher was observed.
            if (result.returncode != 255 or "Permission denied" not in log or status != expected
                    or not exchanges or len(exchanges[0].directions) != 2
                    or any(value[0] != cipher for value in exchanges[0].directions.values())):
                raise RuntimeError(
                    f"{name}: unexpected handshake, authentication result, cipher, or audit status; "
                    f"inspect {args.output / (name + '.log')} and its audit report"
                )
            print(f"  Audit exit {status} (expected {expected}); authentication intentionally denied.", flush=True)
        print(f"Lab complete. Results: {args.output.resolve()}", flush=True)
        return 0
    except (OSError, RuntimeError) as error:
        print(f"Lab failed: {error}", file=sys.stderr)
        return 1
    finally:
        # Only resources created by this invocation are removed; cached legacy
        # and scanner images and the result directory remain available.
        cleanup_failed = False
        for container in containers:
            result = docker("rm", "-f", container, check=False)
            if result.returncode:
                cleanup_failed = True
                print(f"Failed to remove lab container {container}: {result.stderr.strip()}", file=sys.stderr)
        if network_created:
            result = docker("network", "rm", network, check=False)
            if result.returncode:
                cleanup_failed = True
                print(f"Failed to remove lab network {network}: {result.stderr.strip()}", file=sys.stderr)
        if patched_built:
            result = docker("image", "rm", patched, check=False)
            if result.returncode:
                cleanup_failed = True
                print(f"Failed to remove lab image {patched}: {result.stderr.strip()}", file=sys.stderr)
        if cleanup_failed:
            return 1


if __name__ == "__main__":
    sys.exit(main())
