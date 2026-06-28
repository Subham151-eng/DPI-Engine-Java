import os
import subprocess

def main():
    html_file = os.path.abspath("README.html")
    pdf_file = os.path.abspath("README.pdf")
    
    # Clean up old files if they exist
    if os.path.exists(pdf_file):
        try:
            os.remove(pdf_file)
        except Exception:
            pass

    print("Step 1: Creating beautifully styled HTML documentation...")
    
    html_content = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>DPI Engine - Deep Packet Inspection System (Java Edition)</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;600;700&display=swap');
@media print {
    body {
        margin: 20px;
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
    }
    .page-break {
        page-break-before: always;
    }
}
body {
    font-family: 'Inter', sans-serif;
    color: #1f2937;
    margin: 50px auto;
    max-width: 800px;
    line-height: 1.6;
    background-color: #ffffff;
}
.cover-page {
    text-align: center;
    padding-top: 150px;
    height: 90vh;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
}
.cover-title {
    font-size: 38px;
    font-weight: 700;
    color: #1e3a8a;
    margin-bottom: 12px;
    letter-spacing: -0.5px;
}
.cover-subtitle {
    font-size: 18px;
    color: #4b5563;
    margin-bottom: 250px;
}
.cover-meta {
    font-size: 13px;
    color: #6b7280;
    line-height: 1.8;
}
h1 {
    font-size: 24px;
    color: #1e3a8a;
    border-bottom: 2px solid #e2e8f0;
    padding-bottom: 8px;
    margin-top: 40px;
    page-break-after: avoid;
}
h2 {
    font-size: 18px;
    color: #0d9488;
    margin-top: 24px;
    page-break-after: avoid;
}
p {
    font-size: 14px;
    margin-bottom: 16px;
    text-align: justify;
}
ul {
    font-size: 14px;
    margin-bottom: 16px;
    padding-left: 20px;
}
li {
    margin-bottom: 6px;
}
pre {
    background-color: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 12px;
    font-family: 'Courier New', Courier, monospace;
    font-size: 13px;
    overflow-x: auto;
    margin-bottom: 20px;
    white-space: pre-wrap;
    word-wrap: break-word;
}
table {
    width: 100%;
    border-collapse: collapse;
    margin-bottom: 24px;
    margin-top: 12px;
    page-break-inside: avoid;
}
th, td {
    border: 1px solid #cbd5e1;
    padding: 10px;
    text-align: left;
    font-size: 13px;
}
th {
    background-color: #f1f5f9;
    font-weight: 600;
    color: #1e293b;
}
tr:nth-child(even) {
    background-color: #f8fafc;
}
.highlight {
    background-color: #fffbeb;
    border-left: 4px solid #f59e0b;
    padding: 12px;
    font-size: 13px;
    border-radius: 0 6px 6px 0;
    margin-bottom: 20px;
}
.highlight-title {
    font-weight: 600;
    color: #b45309;
    margin-bottom: 4px;
}
</style>
</head>
<body>

    <!-- ─── COVER PAGE ─── -->
    <div class="cover-page">
        <div>
            <div class="cover-title">DPI ENGINE DOCUMENTATION</div>
            <div class="cover-subtitle">Deep Packet Inspection & Stateful Firewall System<br>Java Architecture & User Guide</div>
        </div>
        <div class="cover-meta">
            <strong>Author:</strong> Antigravity AI Coding Assistant<br>
            <strong>Version:</strong> 2.0 (Java Edition)<br>
            <strong>Date:</strong> June 2026
        </div>
    </div>
    
    <div class="page-break"></div>

    <!-- ─── SECTION 1 ─── -->
    <h1>1. What is DPI?</h1>
    <p>
        Deep Packet Inspection (DPI) is an advanced packet filtering technique. 
        Unlike standard firewalls that inspect only the packet headers (such as Layer 3 IP addresses 
        and Layer 4 ports), DPI evaluates the data portion (payload) of a packet as it passes through a checkpoint. 
        This allows the network firewall to identify applications, enforce parental blocks, filter domain names, 
        and intercept security threats.
    </p>
    
    <h2>Real-World Use Cases:</h2>
    <ul>
        <li><strong>Internet Service Providers (ISPs):</strong> Identify and throttle bandwidth-intensive applications like BitTorrent.</li>
        <li><strong>Parental Controls:</strong> Block inappropriate web content directly at the home gateway router.</li>
        <li><strong>Enterprise Security:</strong> Block or audit access to social media or messaging platforms on official office networks.</li>
        <li><strong>Intrusion Detection (IDS/IPS):</strong> Inspect application signatures to detect and block malware payloads.</li>
    </ul>

    <!-- ─── SECTION 2 ─── -->
    <h1>2. Networking Background</h1>
    <p>
        Data travels through layers of encapsulated headers (Ethernet -> IP -> TCP/UDP -> Application Payload). 
        A stateful DPI Engine tracks connections using a <b>Five-Tuple</b>.
    </p>
    
    <table>
        <thead>
            <tr>
                <th>Field</th>
                <th>Example</th>
                <th>Purpose</th>
            </tr>
        </thead>
        <tbody>
            <tr>
                <td><b>Source IP</b></td>
                <td>192.168.1.100</td>
                <td>Identifies the sender device</td>
            </tr>
            <tr>
                <td><b>Destination IP</b></td>
                <td>142.250.190.46</td>
                <td>Identifies the receiver device</td>
            </tr>
            <tr>
                <td><b>Source Port</b></td>
                <td>54321</td>
                <td>Sender's ephemeral application socket</td>
            </tr>
            <tr>
                <td><b>Destination Port</b></td>
                <td>443 (HTTPS)</td>
                <td>Service port being accessed (e.g., 443 = HTTPS, 80 = HTTP, 53 = DNS)</td>
            </tr>
            <tr>
                <td><b>Protocol</b></td>
                <td>TCP (6)</td>
                <td>Transport layer protocol (TCP or UDP)</td>
            </tr>
        </tbody>
    </table>
    
    <h2>What is SNI?</h2>
    <p>
        Server Name Indication (SNI) is an extension of the TLS protocol. During the TLS handshake, 
        the browser sends a <i>Client Hello</i> packet containing the target domain name in plaintext. 
        Even though the subsequent web traffic is encrypted, the DPI engine extracts this plaintext 
        domain name to verify classification or blocking rules.
    </p>

    <div class="page-break"></div>

    <!-- ─── SECTION 3 ─── -->
    <h1>3. Code Structure</h1>
    <p>The system is divided into clear Java packages under <b>com.dpi</b>:</p>
    
    <table>
        <thead>
            <tr>
                <th>Package / File</th>
                <th>Function</th>
            </tr>
        </thead>
        <tbody>
            <tr>
                <td><b>com.dpi.types.AppType</b></td>
                <td>Enum classifying traffic (Google, YouTube, Facebook, DNS, etc.)</td>
            </tr>
            <tr>
                <td><b>com.dpi.types.FiveTuple</b></td>
                <td>Hashable unique key for connection tracking</td>
            </tr>
            <tr>
                <td><b>com.dpi.types.Flow</b></td>
                <td>Tracks state, packet counts, bytes, and blocked status</td>
            </tr>
            <tr>
                <td><b>com.dpi.parser.PcapReader</b></td>
                <td>Binary reader of standard PCAPs with auto endian swapping</td>
            </tr>
            <tr>
                <td><b>com.dpi.parser.PcapWriter</b></td>
                <td>Saves filtered network packets back to a valid PCAP file</td>
            </tr>
            <tr>
                <td><b>com.dpi.parser.PacketParser</b></td>
                <td>Offset decoder for Ethernet, IPv4, TCP, and UDP headers</td>
            </tr>
            <tr>
                <td><b>com.dpi.parser.SNIExtractor</b></td>
                <td>Safely parses hostname SNIs from TLS Client Hello packets</td>
            </tr>
            <tr>
                <td><b>com.dpi.parser.HTTPHostExtractor</b></td>
                <td>Safely parses hostnames from HTTP header text payloads</td>
            </tr>
            <tr>
                <td><b>com.dpi.rules.RuleManager</b></td>
                <td>Thread-safe storage checking active blocklists</td>
            </tr>
            <tr>
                <td><b>com.dpi.mt.DpiEngine</b></td>
                <td>Orchestrates parallel Load Balancer and Fast Path threads</td>
            </tr>
            <tr>
                <td><b>SimpleDpiEngine / MtDpiEngine</b></td>
                <td>Single-threaded and Multi-threaded command line entry points</td>
            </tr>
        </tbody>
    </table>

    <!-- ─── SECTION 4 ─── -->
    <h1>4. Multi-threaded Architecture</h1>
    <p>
        The multi-threaded mode implements a lock-free processing design. The <b>Reader</b> parses the 5-tuple 
        and hashes it. The packet is dispatched via consistent hashing to a <b>Load Balancer</b>, 
        which routes it to a specific <b>Fast Path</b> thread. Each Fast Path thread maintains a private flow table, 
        avoiding thread lock contention completely. A clean shutdown is orchestrated using cascading Poison Pills.
    </p>

    <!-- ─── SECTION 5 ─── -->
    <h1>5. Building and Running</h1>
    
    <h2>Compilation:</h2>
    <pre>javac -d bin src/com/dpi/types/*.java src/com/dpi/parser/*.java src/com/dpi/rules/*.java src/com/dpi/mt/*.java src/com/dpi/*.java</pre>
    
    <h2>Running Single-threaded version:</h2>
    <pre>java -cp bin com.dpi.SimpleDpiEngine input.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --block-domain facebook</pre>

    <h2>Running Multi-threaded version:</h2>
    <pre>java -cp bin com.dpi.MtDpiEngine input.pcap output.pcap --lbs 2 --fps 4 --block-app YouTube --block-ip 192.168.1.50 --block-domain facebook</pre>

    <div class="page-break"></div>

    <!-- ─── SECTION 6 ─── -->
    <h1>6. Understanding the Output</h1>
    <p>A sample report printed by the tool after processing is complete:</p>
    
    <pre>
==============================================================
                      PROCESSING REPORT                        
==============================================================
 Total Packets:                55                             
 Total Bytes:                  4005                           
 TCP Packets:                  45                             
 UDP Packets:                  10                             
==============================================================
 Forwarded:                    39                             
 Dropped:                      16                             
==============================================================
 THREAD STATISTICS                                             
   LB0  dispatched:             19                             
   LB1  dispatched:             36                             
   FP0  processed:              7                              
   FP1  processed:              26                             
   FP2  processed:              12                             
   FP3  processed:              10                             
==============================================================
                   APPLICATION BREAKDOWN                       
==============================================================
 Unknown               21   38.2% #######                     
 DNS                   10   18.2% ###                         
 Google                 6   10.9% ##                          
 GitHub                 6   10.9% ##                          
 YouTube                4    7.3% # (BLOCKED)                 
 TikTok                 4    7.3% # (BLOCKED)                 
 Facebook               3    5.5% #                           
 HTTP                   1    1.8%                           
==============================================================
    </pre>

    <div class="highlight">
        <div class="highlight-title">Important Note on Flow-Based Dropping</div>
        Connection handshake packets (SYN, SYN-ACK) pass through because classification hasn't occurred. 
        Once the TLS Client Hello or HTTP Host is inspected and matches a rule, the flow is marked 
        blocked, and all subsequent data packets are instantly dropped.
    </div>

</body>
</html>
"""
    
    with open(html_file, "w", encoding="utf-8") as f:
        f.write(html_content)
        
    print(f"Created HTML documentation at: {html_file}")
    
    print("Step 2: Launching headless Microsoft Edge to compile PDF...")
    edge_path = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
    
    command = [
        edge_path,
        "--headless",
        "--disable-gpu",
        f"--print-to-pdf={pdf_file}",
        html_file
    ]
    
    try:
        subprocess.run(command, check=True)
        print("Step 3: PDF generated successfully!")
        print(f"File Saved: {pdf_file}")
    except Exception as e:
        print(f"Error compiling PDF via msedge: {e}")

if __name__ == "__main__":
    main()
