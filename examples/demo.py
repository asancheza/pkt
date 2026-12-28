#!/usr/bin/env python3
"""Write a synthetic, offline PCAP using documentation-only addresses."""
import argparse
import ipaddress
import struct
from pathlib import Path


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet(source, destination, source_port, destination_port, protocol, payload=b"",
           flags=0x10, seq=1, ack=1):
    source = ipaddress.ip_address(source).packed
    destination = ipaddress.ip_address(destination).packed
    if protocol == 6:
        transport = struct.pack("!HHIIBBHHH", source_port, destination_port,
                                seq, ack, 0x50, flags, 64240, 0, 0) + payload
        pseudo = source + destination + struct.pack("!BBH", 0, 6, len(transport))
        value = checksum(pseudo + transport)
        transport = transport[:16] + struct.pack("!H", value) + transport[18:]
    else:
        transport = struct.pack("!HHHH", source_port, destination_port,
                                8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(transport), 42,
                     0x4000, 64, protocol, 0, source, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    ethernet = bytes.fromhex("0200000000020200000000010800")
    return ethernet + ip + transport


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    client, server, dns = "192.0.2.10", "198.51.100.24", "192.0.2.53"
    question = b"\x07example\x03com\0\0\x01\0\x01"
    frames = [
        packet(client, dns, 53312, 53, 17,
               struct.pack("!6H", 0x72A1, 0x100, 1, 0, 0, 0) + question),
        packet(dns, client, 53, 53312, 17,
               struct.pack("!6H", 0x72A1, 0x8180, 1, 1, 0, 0) + question +
               b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" +
               ipaddress.ip_address(server).packed),
        packet(client, server, 53320, 443, 6, flags=2, ack=0),
        packet(server, client, 443, 53320, 6, flags=0x12),
        packet(client, server, 53320, 443, 6),
        packet(client, server, 53320, 443, 6, b"synthetic demo payload", flags=0x18),
        packet(server, client, 443, 53320, 6, b"offline example only", flags=0x18),
        packet(client, server, 53320, 443, 6, flags=0x11),
        packet(server, client, 443, 53320, 6, flags=0x11),
        packet(client, "203.0.113.8", 54520, 9000, 17, b"pkt demo: no network I/O"),
    ]
    with args.output.open("wb") as file:
        file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(frames):
            file.write(struct.pack("<IIII", 1700000000, index * 20000,
                                   len(frame), len(frame)))
            file.write(frame)
    print(f"Wrote {len(frames)} generated packets to {args.output}")


if __name__ == "__main__":
    main()
