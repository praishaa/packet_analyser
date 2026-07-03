from scapy.all import *
from datetime import datetime
total_packets=0
tcp_packets=0
udp_packets=0
dns_packets=0
arp_packets=0
ip_count={}

def logging(source,destination,protocol):
    current_time=datetime.now().strftime("%H:%M:%S")
    with open("packet_log.txt","a") as file:
        file.write(
            f"[{current_time}]"
            f"{source}->{destination}"
            f"{protocol} \n"
        )
def packet_callback(packet):
    global total_packets
    global tcp_packets
    global udp_packets
    global dns_packets
    global arp_packets
    total_packets+=1
    source = "N/A"
    destination = "N/A"
    if packet.haslayer(TCP):
        tcp_packets+=1
    if packet.haslayer(UDP):
        udp_packets+=1
    if packet.haslayer(DNS):
        dns_packets+=1
    if packet.haslayer(ARP):
        arp_packets+=1
    if total_packets%20==0:
        print("\n========== STATISTICS ==========")

        print("Total Packets :", total_packets)
        print("TCP Packets   :", tcp_packets)
        print("UDP Packets   :", udp_packets)
        print("DNS Packets   :", dns_packets)
        print("ARP Packets   :", arp_packets)

        print("================================\n")
    if packet.haslayer(IP):
        source=packet[IP].src
        destination=packet[IP].dst
        ip_count[source]=ip_count.get(source,0)+1
        ip_count[destination]=ip_count.get(destination,0)+1
        # print("Source IP:",source)
        # print("Destination IP:",destination)
    #     if packet.haslayer(TCP):
    #         print("protocol: TCP")
    #         print("source port:",packet[TCP].sport)
    #         print("destination port:",packet[TCP].dport)
    #     elif packet.haslayer(UDP):
    #         print("protocol:UDP")
    #         print("Source port:",packet[UDP].sport)
    #         print("destination port:",packet[UDP].dport)
    #     print("-"*40)
    protocol = "OTHER"
    if packet.haslayer(TCP):
        protocol="TCP"
    elif packet.haslayer(UDP):
        protocol="UDP"
    logging(source,destination,protocol)
    if total_packets%50==0:
        print("\n===== TOP TALKERS =====")
        sorted_ips=sorted(ip_count.items(),
                          key=lambda x:x[1],
                          reverse=True)
        for ip,count in sorted_ips[:5]:
            print(ip,":",count)
        
        print("=======================\n")
    if packet.haslayer(DNSQR):

        domain = packet[DNSQR].qname.decode()

        if "in-addr.arpa" not in domain:
            print("DNS QUERY:", domain)
sniff(prn=packet_callback)