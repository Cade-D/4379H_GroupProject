#!/usr/bin/env python3
"""Connect to a local SSH forward and complete a real RFB framebuffer update."""

import json
import socket
import struct
import sys
import time


def read_exact(connection: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise RuntimeError("VNC server closed the connection")
        data.extend(chunk)
    return bytes(data)


def main() -> None:
    port = int(sys.argv[1])
    deadline = time.monotonic() + 30
    while True:
        try:
            connection = socket.create_connection(("127.0.0.1", port), timeout=3)
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.25)
    with connection:
        connection.settimeout(15)
        banner = read_exact(connection, 12)
        if banner != b"RFB 003.008\n":
            raise RuntimeError(f"Unexpected RFB version: {banner!r}")
        connection.sendall(banner)
        count = read_exact(connection, 1)[0]
        security_types = read_exact(connection, count)
        if 1 not in security_types:
            raise RuntimeError(f"VNC server did not offer the isolated no-auth mode: {security_types!r}")
        connection.sendall(b"\x01")
        if read_exact(connection, 4) != b"\x00\x00\x00\x00":
            raise RuntimeError("VNC security negotiation failed")
        connection.sendall(b"\x01")
        header = read_exact(connection, 24)
        width, height = struct.unpack(">HH", header[:4])
        bits_per_pixel = header[4]
        name_length = struct.unpack(">I", header[20:24])[0]
        if not (0 < width <= 4096 and 0 < height <= 4096 and
                bits_per_pixel in (8, 16, 32) and name_length <= 4096):
            raise RuntimeError("Invalid VNC server initialization")
        name = read_exact(connection, name_length).decode("utf-8", errors="replace")
        connection.sendall(struct.pack(">BBHi", 2, 0, 1, 0))
        connection.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, width, height))
        update = read_exact(connection, 4)
        if update[0] != 0 or struct.unpack(">H", update[2:])[0] < 1:
            raise RuntimeError("VNC server did not return a framebuffer update")
        x, y, rect_width, rect_height, encoding = struct.unpack(">HHHHi", read_exact(connection, 12))
        if (encoding != 0 or not rect_width or not rect_height or
                x + rect_width > width or y + rect_height > height):
            raise RuntimeError("Invalid or non-raw framebuffer rectangle")
        size = rect_width * rect_height * (bits_per_pixel // 8)
        read_exact(connection, size)
        print(json.dumps({
            "protocol": banner.decode("ascii").strip(),
            "desktop": name,
            "desktop_size": f"{width}x{height}",
            "framebuffer_rectangle": f"{rect_width}x{rect_height}",
            "framebuffer_bytes_received": size,
        }))


if __name__ == "__main__":
    main()
