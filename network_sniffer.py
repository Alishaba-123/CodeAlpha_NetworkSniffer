from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP

def show_packet(pkt):
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
        proto = pkt[IP].proto
        length = len(pkt)
        if TCP in pkt:
            info = f"TCP sport={pkt[TCP].sport} dport={pkt[TCP].dport}"
        elif UDP in pkt:
            info = f"UDP sport={pkt[UDP].sport} dport={pkt[UDP].dport}"
        elif ICMP in pkt:
            info = "ICMP"
        else:
            info = ""
        print(f"[{length} bytes] {src} -> {dst} | proto={proto} | {info}")
    else:
        print(pkt.summary())

if __name__ == "__main__":
    print("🔍 Starting Network Sniffer... (Press Ctrl + C to stop)")
    sniff(prn=show_packet, store=False, count=20)
