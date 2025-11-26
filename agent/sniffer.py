from scapy.all import sniff, ARP, DNS, IP

def handle_arp(pkt):
    op = pkt[ARP].op
    src_ip = pkt[ARP].psrc
    src_mac = pkt[ARP].hwsrc
    dst_ip = pkt[ARP].pdst

    print(f"[ARP] op={op} src={src_ip}({src_mac}) -> dst={dst_ip}")

def handle_dns(pkt):
    dns = pkt[DNS]

    # DNS 응답만 관심 있음 (qr == 1)
    if dns.qr != 1:
        return
    #ip 없는 패킷은 무시
    if IP not in pkt:
        return

    # 질의 도메인
    qname = dns.qd.qname.decode() if dns.qd and dns.qd.qname else None

    # 응답 IP 여러 개면 전부 리스트로
    answers = []
    if dns.an is not None:
        for i in range(dns.ancount):
            ans = dns.an[i]

            # A(1) or AAAA(28) 타입만 IP로 취급
            if hasattr(ans, "type") and ans.type in (1, 28) and hasattr(ans, "rdata"):
                answers.append(ans.rdata)
            else:
                # IP 아니면 그냥 문자열로만 기록(선택)
                answers.append(str(ans.rdata) if hasattr(ans, "rdata") else str(ans))

    src_ip = pkt[IP].src
    dst_ip = pkt[IP].dst

    print(f"[DNS] {src_ip} → {dst_ip} | {qname} -> {answers}")

def handle_packet(pkt):
    if ARP in pkt:
        handle_arp(pkt)
    if DNS in pkt:
        handle_dns(pkt)

def start_sniff(iface=None, count=0, timeout=30):
    print(f"[*] Starting sniff (ARP + DNS)... timeout={timeout}s")

    sniff(
        iface=iface,
        prn=handle_packet,
        filter="arp or udp port 53",
        store=False,
        count=count,
        timeout=timeout,
    )

    print("[*] Sniffing finished.")

if __name__ == "__main__":
    start_sniff(timeout=30)