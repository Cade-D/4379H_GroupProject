#!/usr/bin/env python3
"""Audit an OpenSSH client debug log for Terrapin mitigation."""

import argparse
from dataclasses import dataclass, field
import re
import sys
from typing import Optional, TextIO


# Strict KEX is indicated only when the initial client and server proposals
# contain their respective markers; neither marker is a negotiated KEX name.
CLIENT_STRICT = "kex-strict-c-v00@openssh.com"
SERVER_STRICT = "kex-strict-s-v00@openssh.com"
# These expressions match OpenSSH client debug output, not raw SSH packets.
PROPOSAL = re.compile(r"^debug\d+: (local client|peer server) KEXINIT proposal\s*$")
KEX_ALGORITHMS = re.compile(r"^debug\d+: KEX algorithms:\s*(\S+)\s*$")
DIRECTION = re.compile(
    r"^debug\d+: kex: (client->server|server->client) cipher: (\S+)"
    r" MAC: (\S+)(?:\s|$)"
)
KEX = re.compile(r"^debug\d+: kex: algorithm: (\S+)\s*$")
NEWKEYS = re.compile(r"^debug\d+: SSH2_MSG_NEWKEYS (sent|received)\s*$")
CBC = re.compile(r"-cbc(?:@[^@\s]+)?$")
CHACHA = "chacha20-poly1305@openssh.com"
DIRECTIONS = ("client->server", "server->client")


@dataclass
class Exchange:
    """Parsed evidence for one initial key exchange or later rekey.

    None distinguishes an unobserved proposal from an observed proposal that
    lacks a strict-KEX marker. Evidence retains the original line and number.
    """

    client_kex: Optional[set[str]] = None
    server_kex: Optional[set[str]] = None
    kex: Optional[str] = None
    directions: dict[str, tuple[str, str]] = field(default_factory=dict)
    newkeys: set[str] = field(default_factory=set)
    evidence: dict[str, tuple[int, str]] = field(default_factory=dict)


def parse_log(lines: TextIO) -> list[Exchange]:
    """Group SSH debug lines into exchanges without merging incomplete rekeys."""
    exchanges: list[Exchange] = []
    current: Optional[Exchange] = None
    proposal_side: Optional[str] = None

    for line_number, line in enumerate(lines, 1):
        line = line.rstrip("\r\n")
        # A new KEXINIT following negotiated directions starts a rekey, even if
        # the log ends before its proposal or NEWKEYS messages appear.
        if (re.match(r"^debug\d+: SSH2_MSG_KEXINIT (?:sent|received)\s*$", line)
                and current is not None
                and len(current.directions) == len(DIRECTIONS)):
            current = Exchange()
            exchanges.append(current)
            proposal_side = None
            continue
        proposal = PROPOSAL.match(line)
        if proposal:
            side = proposal.group(1)
            if current is None or (
                side == "local client"
                and (current.client_kex is not None or current.directions)
            ):
                current = Exchange()
                exchanges.append(current)
            proposal_side = side
            continue

        algorithms = KEX_ALGORITHMS.match(line)
        if algorithms and current is not None and proposal_side:
            # The preceding proposal header identifies which
            # endpoint's algorithm list is being printed.
            values = set(algorithms.group(1).split(","))
            if proposal_side == "local client":
                current.client_kex = values
                current.evidence["client proposal"] = (line_number, line)
            else:
                current.server_kex = values
                current.evidence["server proposal"] = (line_number, line)
            proposal_side = None
            continue

        newkeys = NEWKEYS.match(line)
        if newkeys and current is not None:
            current.newkeys.add(newkeys.group(1))
            current.evidence[f"NEWKEYS {newkeys.group(1)}"] = (line_number, line)
            continue

        direction = DIRECTION.match(line)
        kex = KEX.match(line)
        if direction or kex:
            if current is None:
                current = Exchange()
                exchanges.append(current)
            if direction:
                name, cipher, mac = direction.groups()
                # A repeated negotiated direction or KEX name marks another
                # exchange when its proposal headers were not captured.
                if name in current.directions:
                    current = Exchange()
                    exchanges.append(current)
                current.directions[name] = (cipher, mac)
                current.evidence[name] = (line_number, line)
            elif kex:
                if current.kex is not None:
                    current = Exchange()
                    exchanges.append(current)
                current.kex = kex.group(1)
                current.evidence["key exchange algorithm"] = (line_number, line)
            proposal_side = None

    return exchanges


def strict_status(exchange: Exchange) -> Optional[bool]:
    """Return True for both markers, False for a known absence, else None."""
    client = exchange.client_kex
    server = exchange.server_kex
    if (client is not None and CLIENT_STRICT not in client) or (
        server is not None and SERVER_STRICT not in server
    ):
        return False
    if client is None or server is None:
        return None
    return True


def risky(cipher: str, mac: str) -> bool:
    """Match the specific ChaCha20 and CBC-EtM combinations this audit covers."""
    return cipher == CHACHA or (
        CBC.search(cipher) is not None and mac.endswith("-etm@openssh.com")
    )


def audit(exchanges: list[Exchange]) -> tuple[str, int]:
    """Build a report and exit code: 0 compliant, 1 potential risk, 2 unknown."""
    if not exchanges:
        return "INCONCLUSIVE: no SSH key exchange data found.", 2

    # Strict KEX is determined by the initial proposals, not by later rekeys.
    initial = exchanges[0]
    strict = strict_status(initial)
    lines = [
        "Client strict-kex marker: " + marker_status(initial.client_kex, CLIENT_STRICT),
        "Server strict-kex marker: " + marker_status(initial.server_kex, SERVER_STRICT),
        "Strict kex: " + ("active (indicated by both initial proposals)"
                          if strict and initial.newkeys == {"sent", "received"}
                          else "advertised by both (handshake incomplete)" if strict
                          else "not active" if strict is False else "unknown"),
    ]
    incomplete = False
    vulnerable = False
    for number, exchange in enumerate(exchanges, 1):
        lines.append(f"Key exchange {number}: {exchange.kex or 'unknown'}")
        complete = exchange.newkeys == {"sent", "received"}
        if not complete:
            incomplete = True
            lines.append("  Handshake: incomplete (NEWKEYS sent/received not both observed)")
        for direction in DIRECTIONS:
            algorithms = exchange.directions.get(direction)
            if algorithms is None:
                lines.append(f"  {direction}: cipher unknown, MAC unknown")
                incomplete = True
            else:
                cipher, mac = algorithms
                lines.append(f"  {direction}: cipher {cipher}, MAC {mac}")
                # CBC with an implicit MAC does not provide enough evidence to
                # decide whether the Encrypt-then-MAC condition applies.
                if CBC.search(cipher) and mac == "<implicit>":
                    incomplete = True
                # Accumulate risk so a later safe exchange cannot erase it.
                vulnerable |= complete and risky(cipher, mac)

    # A complete risky exchange with known absent strict KEX is decisive even
    # if another exchange is incomplete; otherwise missing evidence is unknown.
    if strict is False and vulnerable:
        lines.append("Status: POTENTIALLY VULNERABLE (strict kex absent and an affected cipher/MAC is negotiated)")
        status = 1
    elif strict is None or incomplete:
        lines.append("Status: INCONCLUSIVE (missing proposals, algorithms, or completed handshake)")
        status = 2
    elif strict:
        lines.append("Status: COMPLIANT for Terrapin (strict kex indicated)")
        status = 0
    else:
        lines.append("Status: COMPLIANT for Terrapin (no affected cipher/MAC observed)")
        status = 0
    lines.append("Evidence (original SSH log lines):")
    for number, exchange in enumerate(exchanges, 1):
        for label, (line_number, text) in exchange.evidence.items():
            lines.append(f"  Exchange {number}, {label}, line {line_number}: {text}")
    return "\n".join(lines), status


def marker_status(algorithms: Optional[set[str]], marker: str) -> str:
    """Describe a marker without treating a missing proposal as an absence."""
    if algorithms is None:
        return "unknown"
    return "present" if marker in algorithms else "absent"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit an ssh -vvv client stderr log for Terrapin mitigation."
    )
    parser.add_argument("log", nargs="?", type=argparse.FileType("r", encoding="utf-8"),
                        default=sys.stdin, help="log file; omit or use - for stdin")
    args = parser.parse_args()
    try:
        report, status = audit(parse_log(args.log))
    except (OSError, UnicodeError) as error:
        print(f"Error reading SSH log: {error}", file=sys.stderr)
        return 2
    finally:
        if args.log is not sys.stdin:
            args.log.close()
    print(report)
    return status


if __name__ == "__main__":
    sys.exit(main())
