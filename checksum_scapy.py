from scapy.all import rdpcap, IP, TCP, UDP, ICMP

# Load capture file
packets = rdpcap("test.pcap")

# Wireshark packet numbers to verify
wireshark_packet_numbers = [1, 8, 32, 68, 258, 263]

print("Checksum verification for selected packets only:\n")

for num in wireshark_packet_numbers:
    index = num - 1  # Wireshark numbering starts from 1

    if index >= len(packets):
        print(f"Packet {num} not found in capture")
        continue

    pkt = packets[index]

    print("----------------------------------")
    print(f"Wireshark Packet Number: {num}")

    # IPv4 checksum validation
    if IP in pkt:
        ip = pkt[IP]
        original_checksum = ip.chksum

        del ip.chksum
        recalculated_checksum = IP(bytes(ip)).chksum

        print("IPv4 Checksum (Original):   ", hex(original_checksum))
        print("IPv4 Checksum (Calculated):", hex(recalculated_checksum))
    else:
        print("IPv4: Not present")

    # TCP checksum
    if TCP in pkt:
        print("TCP Checksum:", hex(pkt[TCP].chksum))

    # UDP checksum
    if UDP in pkt:
        print("UDP Checksum:", hex(pkt[UDP].chksum))

    # ICMP checksum
    if ICMP in pkt:
        print("ICMP Checksum:", hex(pkt[ICMP].chksum))
