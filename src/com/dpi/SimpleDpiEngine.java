package com.dpi;

import com.dpi.parser.HTTPHostExtractor;
import com.dpi.parser.PacketParser;
import com.dpi.parser.PcapReader;
import com.dpi.parser.PcapWriter;
import com.dpi.parser.SNIExtractor;
import com.dpi.rules.RuleManager;
import com.dpi.types.AppType;
import com.dpi.types.FiveTuple;
import com.dpi.types.Flow;
import com.dpi.types.RawPacket;

import java.io.IOException;
import java.util.*;

public class SimpleDpiEngine {
    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        RuleManager ruleManager = new RuleManager();

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if (arg.equals("--block-app") && i + 1 < args.length) {
                ruleManager.blockApp(args[++i]);
            } else if (arg.equals("--block-ip") && i + 1 < args.length) {
                ruleManager.blockIp(args[++i]);
            } else if (arg.equals("--block-domain") && i + 1 < args.length) {
                ruleManager.blockDomain(args[++i]);
            } else {
                System.err.println("Unknown or invalid argument: " + arg);
                printUsage();
                System.exit(1);
            }
        }

        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║              DPI ENGINE v2.0 (Single-threaded)               ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        System.out.println("[Reader] Processing packets...");

        long totalPackets = 0;
        long totalBytes = 0;
        long tcpPackets = 0;
        long udpPackets = 0;
        long forwardedPackets = 0;
        long droppedPackets = 0;

        Map<FiveTuple, Flow> flows = new HashMap<>();
        Map<AppType, Long> appPackets = new HashMap<>();
        Map<AppType, Long> appBytes = new HashMap<>();
        Map<String, AppType> detectedDomains = new TreeMap<>();

        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {

            reader.open(inputFile);
            writer.open(outputFile, reader.getGlobalHeaderBytes());

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                totalPackets++;
                totalBytes += raw.getData().length;

                PacketParser.ParsedPacket parsed = new PacketParser.ParsedPacket();
                if (!PacketParser.parse(raw, parsed)) {
                    // Forward unparsed packets
                    writer.writePacket(raw);
                    forwardedPackets++;
                    continue;
                }

                if (parsed.hasTcp) tcpPackets++;
                if (parsed.hasUdp) udpPackets++;

                FiveTuple tuple = new FiveTuple(
                    parsed.srcIpNum, parsed.destIpNum,
                    parsed.srcPort, parsed.destPort,
                    parsed.protocol
                );

                Flow flow = flows.get(tuple);
                if (flow == null) {
                    flow = new Flow(tuple);
                    flows.put(tuple, flow);
                }

                flow.incrementPacketCount();
                flow.addBytes(raw.getData().length);

                // Deep Packet Inspection
                if (flow.getAppType() == AppType.UNKNOWN) {
                    if (tuple.getSrcPort() == 53 || tuple.getDstPort() == 53) {
                        flow.setAppType(AppType.DNS);
                    } else if (parsed.hasTcp && parsed.destPort == 443 && parsed.payloadLength > 5) {
                        String sni = SNIExtractor.extract(raw.getData(), parsed.payloadOffset, parsed.payloadLength);
                        if (sni != null) {
                            flow.setSni(sni);
                            flow.setAppType(AppType.sniToAppType(sni));
                        } else {
                            flow.setAppType(AppType.HTTPS);
                        }
                    } else if (parsed.hasTcp && parsed.destPort == 80 && parsed.payloadLength > 5) {
                        String host = HTTPHostExtractor.extract(raw.getData(), parsed.payloadOffset, parsed.payloadLength);
                        if (host != null) {
                            flow.setSni(host);
                            flow.setAppType(AppType.HTTP);
                            AppType app = AppType.sniToAppType(host);
                            if (app != AppType.HTTPS && app != AppType.UNKNOWN) {
                                flow.setAppType(app);
                            }
                        } else {
                            flow.setAppType(AppType.HTTP);
                        }
                    }
                }

                // Check rules
                if (!flow.isBlocked()) {
                    if (ruleManager.isBlocked(tuple.getSrcIp(), flow.getAppType(), flow.getSni())) {
                        flow.setBlocked(true);
                    }
                }

                if (flow.isBlocked()) {
                    droppedPackets++;
                } else {
                    writer.writePacket(raw);
                    forwardedPackets++;
                    if (flow.getSni() != null && !flow.getSni().isEmpty()) {
                        detectedDomains.put(flow.getSni(), flow.getAppType());
                    }
                }

                appPackets.put(flow.getAppType(), appPackets.getOrDefault(flow.getAppType(), 0L) + 1);
                appBytes.put(flow.getAppType(), appBytes.getOrDefault(flow.getAppType(), 0L) + raw.getData().length);
            }

            System.out.println("[Reader] Done reading " + totalPackets + " packets\n");

            // Print report
            System.out.println("╔══════════════════════════════════════════════════════════════╗");
            System.out.println("║                      PROCESSING REPORT                        ║");
            System.out.println("╠══════════════════════════════════════════════════════════════╣");
            System.out.printf("║ Total Packets:                %-30d ║\n", totalPackets);
            System.out.printf("║ Total Bytes:                  %-30d ║\n", totalBytes);
            System.out.printf("║ TCP Packets:                  %-30d ║\n", tcpPackets);
            System.out.printf("║ UDP Packets:                  %-30d ║\n", udpPackets);
            System.out.println("╠══════════════════════════════════════════════════════════════╣");
            System.out.printf("║ Forwarded:                    %-30d ║\n", forwardedPackets);
            System.out.printf("║ Dropped:                      %-30d ║\n", droppedPackets);
            System.out.println("╠══════════════════════════════════════════════════════════════╣");
            System.out.println("║                   APPLICATION BREAKDOWN                       ║");
            System.out.println("╠══════════════════════════════════════════════════════════════╣");

            List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appPackets.entrySet());
            sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

            for (Map.Entry<AppType, Long> entry : sortedApps) {
                AppType app = entry.getKey();
                long count = entry.getValue();
                double pct = totalPackets > 0 ? (100.0 * count / totalPackets) : 0.0;
                int barWidth = (int) (pct / 5.0);
                StringBuilder bar = new StringBuilder();
                for (int i = 0; i < barWidth; i++) bar.append("#");
                
                boolean isBlockedApp = ruleManager.isBlocked(0, app, "");
                String blockedLabel = isBlockedApp ? " (BLOCKED)" : "";

                System.out.printf("║ %-15s %8d %6.1f%% %-25s ║\n",
                    app.toString(), count, pct, bar.toString() + blockedLabel
                );
            }
            System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

            System.out.println("[Detected Domains/SNIs]");
            for (Map.Entry<String, AppType> entry : detectedDomains.entrySet()) {
                System.out.printf("  - %s -> %s\n", entry.getKey(), entry.getValue().toString());
            }

        } catch (IOException e) {
            System.err.println("Execution failed: " + e.getMessage());
        }
    }

    private static void printUsage() {
        System.out.println("Usage: java com.dpi.SimpleDpiEngine <input.pcap> <output.pcap> [options]");
        System.out.println("Options:");
        System.out.println("  --block-app <app>       Block specified application");
        System.out.println("  --block-ip <ip>         Block specified source IP address");
        System.out.println("  --block-domain <dom>    Block domain names matching substring");
    }
}
