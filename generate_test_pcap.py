import struct
import time

def make_pcap_header():
    # magic_number (0xa1b2c3d4), version_major (2), version_minor (4), thiszone (0), sigfigs (0), snaplen (65535), network (1 = Ethernet)
    return struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)

def make_packet_record(data, sec, usec):
    # ts_sec, ts_usec, incl_len, orig_len
    header = struct.pack('<IIII', sec, usec, len(data), len(data))
    return header + data

def make_ethernet_header(src_mac, dst_mac, eth_type=0x0800):
    src_bytes = bytes(int(x, 16) for x in src_mac.split(':'))
    dst_bytes = bytes(int(x, 16) for x in dst_mac.split(':'))
    return dst_bytes + src_bytes + struct.pack('>H', eth_type)

def make_ip_header(src_ip, dst_ip, protocol, payload_len):
    ver_ihl = 0x45
    tos = 0
    total_len = 20 + payload_len
    ident = 0x1234
    flags_offset = 0x4000  # Don't fragment
    ttl = 64
    checksum = 0
    
    src_bytes = bytes(int(x) for x in src_ip.split('.'))
    dst_bytes = bytes(int(x) for x in dst_ip.split('.'))
    
    # Pack header with 0 checksum to compute it
    header = struct.pack('>BBHHHBBH4s4s', ver_ihl, tos, total_len, ident, flags_offset, ttl, protocol, checksum, src_bytes, dst_bytes)
    
    # Compute IPv4 checksum
    words = struct.unpack(f'>{len(header)//2}H', header)
    chk = sum(words)
    while chk >> 16:
        chk = (chk & 0xffff) + (chk >> 16)
    chk = ~chk & 0xffff
    
    # Re-pack with valid checksum
    return struct.pack('>BBHHHBBH4s4s', ver_ihl, tos, total_len, ident, flags_offset, ttl, protocol, chk, src_bytes, dst_bytes)

def make_tcp_header(src_port, dst_port, payload_len, seq=1, ack=1, flags=0x18):  # 0x18 = PSH, ACK
    offset_res = 5 << 4  # 20 bytes TCP header length (no options)
    window = 64240
    checksum = 0
    urg = 0
    return struct.pack('>HHIIBBHHH', src_port, dst_port, seq, ack, offset_res, flags, window, checksum, urg)

def make_udp_header(src_port, dst_port, payload_len):
    length = 8 + payload_len
    checksum = 0
    return struct.pack('>HHHH', src_port, dst_port, length, checksum)

def make_tls_client_hello(domain):
    domain_bytes = domain.encode('ascii')
    # Server Name list
    server_name = b'\x00' + len(domain_bytes).to_bytes(2, 'big') + domain_bytes
    sni_list = len(server_name).to_bytes(2, 'big') + server_name
    # SNI Extension: type 00 00, length, list
    sni_ext = b'\x00\x00' + len(sni_list).to_bytes(2, 'big') + sni_list
    
    # Extensions header
    exts = len(sni_ext).to_bytes(2, 'big') + sni_ext
    
    # Client Hello Body
    client_hello = (
        b'\x03\x03' +  # Version 1.2
        b'\x01\x02\x03\x04' * 8 +  # Random 32 bytes
        b'\x00' +  # Session ID Length
        b'\x00\x02\x00\x2f' +  # Cipher suites
        b'\x01\x00' +  # Compression methods
        exts
    )
    
    # Handshake header: type 1 (Client Hello), length
    handshake = b'\x01' + len(client_hello).to_bytes(3, 'big') + client_hello
    
    # TLS Record: type 22 (0x16 Handshake), version 03 01 (TLS 1.0), length
    tls_record = b'\x16\x03\x01' + len(handshake).to_bytes(2, 'big') + handshake
    return tls_record

def make_http_get(host, path="/"):
    http_str = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"
    return http_str.encode('ascii')

def main():
    pcap_data = bytearray()
    pcap_data.extend(make_pcap_header())
    
    sec = int(time.time())
    usec = 0
    
    def add_packet(eth_src, eth_dst, ip_src, ip_dst, proto, sport, dport, payload, tcp_flags=0x18):
        nonlocal sec, usec
        eth = make_ethernet_header(eth_src, eth_dst)
        ip = make_ip_header(ip_src, ip_dst, proto, (20 if proto == 6 else 8) + len(payload))
        
        if proto == 6:
            transport = make_tcp_header(sport, dport, len(payload), flags=tcp_flags)
        else:
            transport = make_udp_header(sport, dport, len(payload))
            
        full_packet = eth + ip + transport + payload
        pcap_data.extend(make_packet_record(full_packet, sec, usec))
        usec += 1000
        if usec >= 1000000:
            sec += 1
            usec = 0

    # 1. DNS Query & Response
    dns_query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07youtube\x03com\x00\x00\x01\x00\x01'
    dns_resp = dns_query + b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xac\xd9\x0e\xce'
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "8.8.8.8", 17, 54321, 53, dns_query)
    add_packet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "8.8.8.8", "192.168.1.100", 17, 53, 54321, dns_resp)

    # 2. Connection to YouTube (HTTPS) - Blocked Application (or block domain)
    # TCP 3-way handshake
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "172.217.14.206", 6, 54321, 443, b"", tcp_flags=0x02) # SYN
    add_packet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "172.217.14.206", "192.168.1.100", 6, 443, 54321, b"", tcp_flags=0x12) # SYN-ACK
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "172.217.14.206", 6, 54321, 443, b"", tcp_flags=0x10) # ACK
    # TLS Client Hello with SNI: www.youtube.com
    client_hello_yt = make_tls_client_hello("www.youtube.com")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "172.217.14.206", 6, 54321, 443, client_hello_yt)
    # Subsequent Data packets (should be dropped after classification)
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "172.217.14.206", 6, 54321, 443, b"Encrypted Application Data 1")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "172.217.14.206", 6, 54321, 443, b"Encrypted Application Data 2")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "172.217.14.206", 6, 54321, 443, b"Encrypted Application Data 3")

    # 3. Connection to Facebook (HTTPS) - Blocked Domain "facebook"
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "157.240.22.35", 6, 54322, 443, b"", tcp_flags=0x02) # SYN
    add_packet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "157.240.22.35", "192.168.1.100", 6, 443, 54322, b"", tcp_flags=0x12) # SYN-ACK
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "157.240.22.35", 6, 54322, 443, b"", tcp_flags=0x10) # ACK
    # TLS Client Hello with SNI: www.facebook.com
    client_hello_fb = make_tls_client_hello("www.facebook.com")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "157.240.22.35", 6, 54322, 443, client_hello_fb)
    # Subsequent Data packets (should be dropped after classification)
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "157.240.22.35", 6, 54322, 443, b"Encrypted FB Data 1")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "157.240.22.35", 6, 54322, 443, b"Encrypted FB Data 2")

    # 4. Connection to Google (HTTPS) - Allowed HTTPS traffic
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "142.250.190.46", 6, 54323, 443, b"", tcp_flags=0x02) # SYN
    add_packet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "142.250.190.46", "192.168.1.100", 6, 443, 54323, b"", tcp_flags=0x12) # SYN-ACK
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "142.250.190.46", 6, 54323, 443, b"", tcp_flags=0x10) # ACK
    # TLS Client Hello with SNI: www.google.com
    client_hello_gg = make_tls_client_hello("www.google.com")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "142.250.190.46", 6, 54323, 443, client_hello_gg)
    # Subsequent Data packets (should be forwarded)
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "142.250.190.46", 6, 54323, 443, b"Encrypted Google Data 1")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "142.250.190.46", 6, 54323, 443, b"Encrypted Google Data 2")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "142.250.190.46", 6, 54323, 443, b"Encrypted Google Data 3")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "142.250.190.46", 6, 54323, 443, b"Encrypted Google Data 4")

    # 5. Connection to GitHub (HTTPS) - Allowed HTTPS traffic
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "140.82.121.4", 6, 54324, 443, b"", tcp_flags=0x02) # SYN
    add_packet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "140.82.121.4", "192.168.1.100", 6, 443, 54324, b"", tcp_flags=0x12) # SYN-ACK
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "140.82.121.4", 6, 54324, 443, b"", tcp_flags=0x10) # ACK
    # TLS Client Hello with SNI: github.com
    client_hello_gh = make_tls_client_hello("github.com")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "140.82.121.4", 6, 54324, 443, client_hello_gh)
    # Subsequent Data packets (should be forwarded)
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "140.82.121.4", 6, 54324, 443, b"Encrypted GitHub Data 1")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "140.82.121.4", 6, 54324, 443, b"Encrypted GitHub Data 2")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "140.82.121.4", 6, 54324, 443, b"Encrypted GitHub Data 3")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "140.82.121.4", 6, 54324, 443, b"Encrypted GitHub Data 4")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "140.82.121.4", 6, 54324, 443, b"Encrypted GitHub Data 5")

    # 6. Connection to TikTok (HTTPS) - Blocked Application (or block domain)
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "130.44.213.78", 6, 54325, 443, b"", tcp_flags=0x02) # SYN
    add_packet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "130.44.213.78", "192.168.1.100", 6, 443, 54325, b"", tcp_flags=0x12) # SYN-ACK
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "130.44.213.78", 6, 54325, 443, b"", tcp_flags=0x10) # ACK
    # TLS Client Hello with SNI: www.tiktok.com
    client_hello_tt = make_tls_client_hello("www.tiktok.com")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "130.44.213.78", 6, 54325, 443, client_hello_tt)
    # Subsequent Data packets (should be dropped after classification)
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "130.44.213.78", 6, 54325, 443, b"Encrypted TikTok Data 1")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "130.44.213.78", 6, 54325, 443, b"Encrypted TikTok Data 2")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "130.44.213.78", 6, 54325, 443, b"Encrypted TikTok Data 3")

    # 7. HTTP connection (port 80) GET - Allowed HTTP traffic
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "93.184.216.34", 6, 54326, 80, b"", tcp_flags=0x02) # SYN
    add_packet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "93.184.216.34", "192.168.1.100", 6, 80, 54326, b"", tcp_flags=0x12) # SYN-ACK
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "93.184.216.34", 6, 54326, 80, b"", tcp_flags=0x10) # ACK
    # HTTP GET Host: example.com
    http_get = make_http_get("example.com")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", "93.184.216.34", 6, 54326, 80, http_get)
    # Response
    http_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nHello World!"
    add_packet("00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff", "93.184.216.34", "192.168.1.100", 6, 80, 54326, http_resp)

    # 8. Connection from Blocked IP (192.168.1.50) - All packets should be dropped!
    # Let's send a few packets (e.g. 5 packets) to a generic destination
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.50", "8.8.8.8", 17, 12345, 53, b"DNS query from blocked IP")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.50", "1.1.1.1", 17, 12346, 53, b"Another DNS query")
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.50", "142.250.190.46", 6, 43210, 443, b"", tcp_flags=0x02) # SYN
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.50", "142.250.190.46", 6, 43210, 443, b"", tcp_flags=0x10) # ACK
    add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.50", "142.250.190.46", 6, 43210, 443, make_tls_client_hello("www.google.com"))

    # Let's generate additional background/dummy packets to reach around 50 total packets.
    # Currently we have:
    # 2 (DNS) + 7 (YT) + 6 (FB) + 8 (GG) + 9 (GH) + 7 (TT) + 5 (HTTP) + 5 (Blocked IP) = 49 packets.
    # Let's add a few more plain UDP or DNS queries to make it exactly 55 packets!
    for i in range(6):
        add_packet("aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55", "192.168.1.100", f"8.8.8.{i+1}", 17, 54321, 53, b"\x00\x00\x01\x00\x00\x01\x00\x00...")

    with open("test_dpi.pcap", "wb") as f:
        f.write(pcap_data)
        
    print(f"Generated test_dpi.pcap with {len(pcap_data)} bytes containing 55 packets.")

if __name__ == "__main__":
    main()
