"""Sends a DNS query over UDP to public resolvers: is outbound UDP (with replies) possible?"""
import socket, struct, time

def query(server, name="example.com"):
    packet = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    packet += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4)
    started = time.monotonic()
    try:
        s.sendto(packet, (server, 53))
        data, _ = s.recvfrom(512)
        return f"reply {len(data)} bytes in {time.monotonic() - started:.2f}s"
    except Exception as e:
        return f"no reply ({e})"

for server in ("8.8.8.8", "1.1.1.1", "9.9.9.9"):
    print(server, query(server))
