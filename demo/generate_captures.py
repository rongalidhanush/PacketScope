"""Generate offline, synthetic PCAPNG examples for the PacketScope dashboard."""

from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, ICMP, Raw
from scapy.utils import wrpcapng


OUT = Path(__file__).resolve().parent / "captures"
OUT.mkdir(parents=True, exist_ok=True)
BASE = 1_780_000_000.0
MACS = {
    "192.0.2.10": "02:00:00:00:02:10",
    "192.0.2.20": "02:00:00:00:02:20",
    "198.51.100.20": "02:00:00:00:51:20",
    "198.51.100.53": "02:00:00:00:51:53",
    "203.0.113.30": "02:00:00:00:13:30",
    "203.0.113.40": "02:00:00:00:13:40",
    "127.0.0.1": "02:00:00:00:7f:01",
}


def frame(src, dst, transport, offset, ttl=64):
    packet = Ether(src=MACS[src], dst=MACS[dst]) / IP(src=src, dst=dst, ttl=ttl) / transport
    packet.time = BASE + offset
    return packet


def tcp_session(src, dst, sport, dport, offset, payload=True):
    seq, peer = 1000 + sport, 8000 + dport
    packets = [
        frame(src, dst, TCP(sport=sport, dport=dport, seq=seq, flags="S"), offset),
        frame(dst, src, TCP(sport=dport, dport=sport, seq=peer, ack=seq + 1, flags="SA"), offset + .03, 58),
        frame(src, dst, TCP(sport=sport, dport=dport, seq=seq + 1, ack=peer + 1, flags="A"), offset + .06),
    ]
    if payload:
        packets.extend([
            frame(src, dst, TCP(sport=sport, dport=dport, seq=seq + 1, ack=peer + 1, flags="PA") / Raw(load=b"demo"), offset + .10),
            frame(dst, src, TCP(sport=dport, dport=sport, seq=peer + 1, ack=seq + 5, flags="PA") / Raw(load=b"reply"), offset + .14, 58),
        ])
    packets.extend([
        frame(src, dst, TCP(sport=sport, dport=dport, seq=seq + 5, ack=peer + 6, flags="FA"), offset + .18),
        frame(dst, src, TCP(sport=dport, dport=sport, seq=peer + 6, ack=seq + 6, flags="FA"), offset + .21, 58),
        frame(src, dst, TCP(sport=sport, dport=dport, seq=seq + 6, ack=peer + 7, flags="A"), offset + .24),
    ])
    return packets


def udp_exchange(src, dst, sport, dport, offset, reverse=True):
    packets = [frame(src, dst, UDP(sport=sport, dport=dport) / Raw(load=b"synthetic"), offset)]
    if reverse:
        packets.append(frame(dst, src, UDP(sport=dport, dport=sport) / Raw(load=b"synthetic-response"), offset + .04, 58))
    return packets


def ping(src, dst, offset, count=3):
    packets = []
    for i in range(count):
        packets.append(frame(src, dst, ICMP(type=8, id=9, seq=i + 1) / Raw(load=b"lab"), offset + i * .2))
        packets.append(frame(dst, src, ICMP(type=0, id=9, seq=i + 1) / Raw(load=b"lab"), offset + i * .2 + .03, 58))
    return packets


def save(filename, packets):
    packets.sort(key=lambda packet: float(packet.time))
    wrpcapng(str(OUT / filename), packets)
    print(f"{filename}: {len(packets)} synthetic packets")


# 01 — Ordinary bidirectional web sessions and a small DNS lookup.
packets = tcp_session("192.0.2.10", "198.51.100.20", 49152, 80, .0)
packets += tcp_session("192.0.2.10", "198.51.100.20", 49153, 443, .4)
packets += udp_exchange("192.0.2.10", "198.51.100.53", 53000, 53, .8)
save("01-web-and-dns-baseline.pcapng", packets)

# 02 — DNS, NTP, and DHCP port examples carried by UDP.
packets = []
packets += udp_exchange("192.0.2.10", "198.51.100.53", 53001, 53, .0)
packets += udp_exchange("192.0.2.20", "198.51.100.53", 54000, 123, .3)
packets += udp_exchange("192.0.2.10", "198.51.100.20", 68, 67, .6)
save("02-udp-dns-ntp-dhcp.pcapng", packets)

# 03 — ICMP echo request/reply pairs between two documentation-range hosts.
save("03-icmp-ping-roundtrips.pcapng", ping("192.0.2.10", "198.51.100.20", 0, 8))

# 04 — A synthetic TCP SYN sweep across many destination ports.
ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 587, 993, 3306, 5432, 8080, 8443, 9999]
packets = [frame("192.0.2.10", "198.51.100.20", TCP(sport=50000 + i, dport=port, seq=20000 + i, flags="S"), i * .04) for i, port in enumerate(ports)]
save("04-tcp-port-sweep-review.pcapng", packets)

# 05 — A synthetic UDP packet-rate burst; packets are written to a file only.
packets = [frame("192.0.2.10", "198.51.100.20", UDP(sport=40000, dport=9000), .2 + i * .001) for i in range(1200)]
save("05-high-rate-udp-review.pcapng", packets)

# 06 — Repeated SYN requests to one port, grouped in one ten-second window.
packets = [frame("192.0.2.10", "198.51.100.20", TCP(sport=51000, dport=22, seq=30000 + i, flags="S"), .2 + i * .08) for i in range(30)]
save("06-repeated-syn-burst-review.pcapng", packets)

# 07 — Mixed TCP, UDP, and ICMP conversations across three distinct hosts.
packets = tcp_session("192.0.2.10", "198.51.100.20", 49200, 22, .0)
packets += tcp_session("192.0.2.20", "203.0.113.30", 49201, 25, .5)
packets += udp_exchange("203.0.113.30", "198.51.100.53", 53020, 53, 1.0)
packets += udp_exchange("192.0.2.20", "198.51.100.20", 49202, 161, 1.3)
packets += ping("192.0.2.10", "203.0.113.30", 1.6, 2)
save("07-mixed-protocol-multihost.pcapng", packets)

# 08 — Only loopback/self-address flows: summaries work, ML excludes these.
packets = tcp_session("127.0.0.1", "127.0.0.1", 52100, 8080, .0)
packets += udp_exchange("127.0.0.1", "127.0.0.1", 52101, 53, .5)
packets += ping("127.0.0.1", "127.0.0.1", .8, 2)
save("08-loopback-only-unscored.pcapng", packets)

# 09 — Short one-way TCP and UDP requests to fewer than ten service ports.
ports = [22, 53, 80, 123, 443, 8080]
packets = [frame("192.0.2.10", "198.51.100.20", TCP(sport=53000 + i, dport=port, seq=40000 + i, flags="S"), i * .12) for i, port in enumerate(ports)]
packets += [udp_exchange("192.0.2.20", "198.51.100.53", 55000 + i, port, .9 + i * .1, reverse=False)[0] for i, port in enumerate([53, 123])]
save("09-short-one-way-requests.pcapng", packets)

# 10 — Several independent host pairs with routine application-port sessions.
packets = tcp_session("192.0.2.10", "198.51.100.20", 49300, 80, .0)
packets += tcp_session("192.0.2.20", "203.0.113.30", 49301, 443, .45)
packets += tcp_session("203.0.113.40", "198.51.100.20", 49302, 110, .9)
packets += udp_exchange("192.0.2.10", "198.51.100.53", 55100, 53, 1.2)
packets += ping("203.0.113.40", "192.0.2.20", 1.5, 3)
save("10-multiple-host-pairs.pcapng", packets)

# 11 — Routine ICMP echo checks. No SYN sweep, SYN burst, or high-rate pattern.
packets = ping("192.0.2.10", "198.51.100.20", 0, count=8)
save("11-routine-icmp-one-pair.pcapng", packets)

# 12 — Low-volume routine pings across three host pairs.
packets = []
packets += ping("192.0.2.10", "198.51.100.20", 0, count=4)
packets += ping("192.0.2.20", "198.51.100.53", 2, count=4)
packets += ping("203.0.113.30", "203.0.113.40", 4, count=4)
save("12-routine-icmp-three-pairs.pcapng", packets)

# 13 — Spaced health-check pings across five host pairs.
packets = []
packets += ping("192.0.2.10", "198.51.100.20", 0, count=8)
packets += ping("192.0.2.20", "198.51.100.53", 4, count=8)
packets += ping("203.0.113.30", "203.0.113.40", 8, count=8)
packets += ping("192.0.2.10", "198.51.100.53", 12, count=8)
packets += ping("192.0.2.20", "203.0.113.30", 16, count=8)
save("13-routine-icmp-five-pairs.pcapng", packets)
