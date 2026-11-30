# Lab tools

Run the commands below from the repository root unless noted otherwise.

## Interactive handshake visualizer

Open [terrapin-visualizer.html](../terrapin-visualizer.html) in a browser to
step through a simplified SSH handshake and encrypted VNC tunnel. It runs
locally without Docker, external libraries, or network access.

The default legacy scenario shows an injected IGNORE and a dropped EXT_INFO.
Enable strict KEX to see the unexpected packet rejected, or uncheck the
injection to see a clean strict-KEX handshake and the NEWKEYS counter reset.
Changing either setting resets the simulation. The displayed counters model
only server-to-client packets; omitted packets and the other direction make
the numbers illustrative, not a packet capture or a live attack.

## Local live comparison dashboard

The dashboard starts the isolated comparison and shows its progress and audit
reports in two columns. It needs Python 3.9+ and Docker with Linux containers.
Internet access is needed to build or obtain the images:

```powershell
python .\dashboard\server.py
```

Open `http://127.0.0.1:8765/`, select **SSH comparison**, then **Run comparison**, and wait for both
columns to show Completed. The left column shows legacy/ChaCha20 handshakes;
the right shows the patched/strict-KEX and AES-CTR controls. Scroll the event
timelines to review the original audit evidence and scanner output. Select
**Open handshake simulation** for the separate illustrative animation.

For the VNC experiment, select **VNC over SSH**, then **Run VNC experiment**.
The timeline shows an authenticated SSH forward, real RFB 3.8 initialization
and framebuffer bytes, and the audit of that same connection. It compares
legacy ChaCha20 against an AES-256-CTR control; it does not display an
interactive desktop. Each `terrapin-lab-results-vnc-*` directory contains
`*.ssh.log`, `*.audit.txt`, `*.rfb.json`, and image metadata.

The VNC server is x11vnc backed by Xvfb, bound to the server container's
loopback interface. VNC authentication is disabled **only in this disposable
lab**; SSH uses a freshly generated public key and disables host-key checking
only for the disposable peer. No ports are published, and the containers,
internal network, and uniquely tagged VNC image are removed after the run.
Anyone with Docker daemon access can still access these resources. Build
cache and the existing or newly built legacy image remain. Do not copy this
insecure VNC configuration to a real system.

This demonstrates a real VNC protocol connection over an SSH transport with
potentially vulnerable negotiation, not a successful attack, VNC plaintext
exposure, or a VNC-specific vulnerability. The AES control is compliant only
under the auditor's Terrapin check.

On Linux or macOS, use `python3 dashboard/server.py`. Set a different port with
`--port 8766`. The server binds only to `127.0.0.1`; leave it running until the
lab completes, then stop it with Ctrl+C. The run writes a unique
`terrapin-lab-results-*` directory in the repository root, containing logs,
reports, scanner output, and image metadata. These directories and the
`dashboard/events.jsonl` stream are ignored by Git and may contain sensitive
details. The dashboard replays previous events on reload; a new run resets the
display, not the saved evidence.

The fixed commands accept no browser-provided arguments, and only one
experiment can run at a time through the dashboard. Requests require the
`X-Lab-Action: start` header and browser-originated requests must match the
dashboard's origin. This is not authentication: other local processes can
access the API. The dashboard displays producer-reported events and does not
verify an exploit.

## Audit an SSH connection for Terrapin

The offline auditor reads an OpenSSH client `ssh -vvv` stderr log and checks the
initial strict-kex advertisements and the negotiated cipher and MAC in both
directions, including any rekeys visible in the log. It does not connect to a
server or perform an attack. Python 3.9 or later is required; no additional
packages are needed.

Capture a complete log from the start of **one** connection you are authorized
to test, then audit it:

```bash
ssh -vvv user@example.com 2>ssh-debug.log
python3 scripts/audit_terrapin.py ssh-debug.log
```

Alternatively, pipe an existing log to standard input:

```bash
cat ssh-debug.log | python3 scripts/audit_terrapin.py
```

On Windows, from PowerShell, use `cmd` to capture stderr as a text file:

```powershell
cmd /c "ssh -vvv user@example.com 2> ssh-debug.log"
python .\scripts\audit_terrapin.py .\ssh-debug.log
```

Debug logs may contain hostnames, usernames, and other sensitive connection
details; protect them accordingly. For a tunnel, audit the SSH connection that
carries it. This checks SSH transport negotiation, not VNC authentication or
an actual attack.

The auditor reports potentially vulnerable when strict kex is absent and either
direction uses ChaCha20-Poly1305 or CBC with an OpenSSH encrypt-then-MAC.
It reports inconclusive for missing information or incomplete key exchanges;
both `SSH2_MSG_NEWKEYS sent` and `received` must appear for each exchange.
Exit codes are 0 for compliant under this check, 1 for potentially vulnerable,
and 2 for inconclusive or input errors. "Compliant" is limited to this Terrapin
check; it does not certify the security of the connection or implementation.
Strict-kex status is inferred from the initial client and server advertisements,
not independently verified against a packet capture or endpoint configuration.
The report includes the original proposal, negotiated-algorithm, and NEWKEYS
lines with their line numbers, so the verdict can be checked against the log.

### Isolated comparison lab

The lab compares OpenSSH 9.5p1 with a patched Alpine OpenSSH client and server,
and probes both servers with the official
[Terrapin-Scanner](https://github.com/RUB-NDS/Terrapin-Scanner). It requires
Python 3.9+, Docker with Linux containers, and network access to build images
and obtain the scanner. On Windows, run from PowerShell at the repository root:

```powershell
python .\scripts\run_terrapin_lab.py --output .\terrapin-lab-results
```

On Linux or macOS, use `python3 scripts/run_terrapin_lab.py --output terrapin-lab-results`.
The output directory must **not already exist**; use a different name for each
run. The script creates an internal Docker network with no published ports,
generates disposable server host keys inside the containers, and removes its
containers, network, and uniquely tagged patched image afterward. Build cache
and any pulled scanner or existing artifact images remain. Other users
with access to the Docker daemon can still access the lab containers.

The four connections force the cipher shown and verify the audit result:

| Client | Server | Cipher | Expected audit |
| --- | --- | --- | --- |
| Patched | Patched | ChaCha20-Poly1305 | Compliant: strict kex |
| Patched | 9.5p1 | ChaCha20-Poly1305 | Potentially vulnerable |
| 9.5p1 | Patched | ChaCha20-Poly1305 | Potentially vulnerable |
| Patched | 9.5p1 | AES-256-CTR | Compliant under this check |

Each SSH client completes key exchange but deliberately uses no authentication
credentials and is denied login. Host key verification is disabled **only for
these disposable lab connections**. Thus, the experiment does not establish a
VNC tunnel, test an authenticated session, or execute an attack.

The output contains the full SSH stderr logs, auditor reports, scanner JSON
for each server, client versions, and Docker image IDs. Logs can contain
network or connection details; review before sharing. The scanner checks an
endpoint's advertised support, not the cipher negotiated by a particular
connection, so its result can differ from the auditor's. The AES-CTR result
only means it is outside this auditor's specified ChaCha20/CBC-EtM check.
The patched image and scanner use versioned/tagged images but tags can change;
the recorded image IDs identify what was actually used.

`tests/fixtures` contains selected lines from real lab captures (OpenSSH 9.7p1
and 9.5p1), with other log lines omitted. Run the focused regression tests with:

```bash
python -m unittest discover -s tests -p test_audit_terrapin.py -v
```

