package com.dpi.mt;

import com.dpi.parser.PacketParser;
import com.dpi.parser.PcapReader;
import com.dpi.parser.PcapWriter;
import com.dpi.rules.RuleManager;
import com.dpi.types.AppType;
import com.dpi.types.FiveTuple;
import com.dpi.types.RawPacket;

import java.io.IOException;
import java.util.*;
import java.util.concurrent.*;

public class DpiEngine {
    private final int numLbs;
    private final int numFps;
    private String inputFile;
    private String outputFile;
    private RuleManager ruleManager;

    private final PcapReader reader = new PcapReader();
    private final PcapWriter writer = new PcapWriter();

    private final List<BlockingQueue<RawPacket>> lbQueues = new ArrayList<>();
    private final List<BlockingQueue<RawPacket>> fpQueues = new ArrayList<>();
    private final BlockingQueue<RawPacket> outputQueue = new LinkedBlockingQueue<>(20000);

    private final List<LoadBalancer> lbs = new ArrayList<>();
    private final List<FastPath> fps = new ArrayList<>();

    private final List<Thread> lbThreads = new ArrayList<>();
    private final List<Thread> fpThreads = new ArrayList<>();
    private Thread writerThread;

    private long totalPacketsRead = 0;
    private long totalBytesRead = 0;
    private long tcpPackets = 0;
    private long udpPackets = 0;

    public DpiEngine(int numLbs, int numFps) {
        this.numLbs = numLbs;
        this.numFps = numFps;
    }

    public boolean configure(String inputFile, String outputFile, RuleManager ruleManager) {
        this.inputFile = inputFile;
        this.outputFile = outputFile;
        this.ruleManager = ruleManager;

        try {
            reader.open(inputFile);
            writer.open(outputFile, reader.getGlobalHeaderBytes());
            return true;
        } catch (IOException e) {
            System.err.println("Configuration failed: " + e.getMessage());
            return false;
        }
    }

    public void run() {
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║              DPI ENGINE v2.0 (Multi-threaded)                ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Load Balancers:  %-4d FPs per LB:  %-4d Total FPs:  %-4d     ║\n", numLbs, numFps / numLbs, numFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        // Initialize queues and worker structures
        for (int i = 0; i < numFps; i++) {
            fpQueues.add(new LinkedBlockingQueue<>(10000));
            FastPath fp = new FastPath(i, fpQueues.get(i), outputQueue, ruleManager);
            fps.add(fp);
        }

        for (int i = 0; i < numLbs; i++) {
            lbQueues.add(new LinkedBlockingQueue<>(10000));
            LoadBalancer lb = new LoadBalancer(i, lbQueues.get(i), fpQueues);
            lbs.add(lb);
        }

        // Start Fast Path worker threads
        for (int i = 0; i < numFps; i++) {
            Thread t = new Thread(fps.get(i), "FastPath-" + i);
            fpThreads.add(t);
            t.start();
        }

        // Start Load Balancer worker threads
        for (int i = 0; i < numLbs; i++) {
            Thread t = new Thread(lbs.get(i), "LoadBalancer-" + i);
            lbThreads.add(t);
            t.start();
        }

        // Start Writer thread
        writerThread = new Thread(this::writerLoop, "PcapWriter");
        writerThread.start();

        System.out.println("[Reader] Processing packets...");

        // Main thread acts as the Reader thread
        try {
            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                totalPacketsRead++;
                totalBytesRead += raw.getData().length;

                // Parse 5-tuple in the reader thread to allow load balancing
                PacketParser.ParsedPacket parsed = new PacketParser.ParsedPacket();
                if (PacketParser.parse(raw, parsed)) {
                    if (parsed.hasTcp) tcpPackets++;
                    if (parsed.hasUdp) udpPackets++;

                    FiveTuple tuple = new FiveTuple(
                        parsed.srcIpNum, parsed.destIpNum,
                        parsed.srcPort, parsed.destPort,
                        parsed.protocol
                    );
                    raw.setTuple(tuple);
                }

                // If not parsed (non-TCP/UDP/IPv4), fallback to general dispatcher key
                if (raw.getTuple() == null) {
                    raw.setTuple(new FiveTuple(0, 0, 0, 0, 0));
                }

                // Consistent hashing to dispatch to Load Balancer
                int lbIndex = (raw.getHashVal() & Integer.MAX_VALUE) % numLbs;
                lbQueues.get(lbIndex).put(raw);
            }
        } catch (IOException | InterruptedException e) {
            System.err.println("Error reading packets: " + e.getMessage());
        }

        System.out.println("[Reader] Done reading " + totalPacketsRead + " packets");

        // Clean Shutdown Protocol
        try {
            // 1. Poison LB threads
            for (int i = 0; i < numLbs; i++) {
                lbQueues.get(i).put(RawPacket.createPoisonPill());
            }

            // 2. Wait for LB threads to finish dispatching
            for (Thread t : lbThreads) {
                t.join();
            }

            // 3. Poison FP threads
            for (int i = 0; i < numFps; i++) {
                fpQueues.get(i).put(RawPacket.createPoisonPill());
            }

            // 4. Wait for FP threads to finish processing
            for (Thread t : fpThreads) {
                t.join();
            }

            // 5. Wait for Writer thread to flush and finish
            writerThread.join();

            // 6. Close file handles
            reader.close();
            writer.close();

        } catch (InterruptedException | IOException e) {
            System.err.println("Error during engine shutdown: " + e.getMessage());
        }
    }

    private void writerLoop() {
        int poisonPillsReceived = 0;
        try {
            while (poisonPillsReceived < numFps) {
                RawPacket pkt = outputQueue.take();
                if (pkt.isPoisonPill()) {
                    poisonPillsReceived++;
                    continue;
                }
                writer.writePacket(pkt);
            }
        } catch (InterruptedException | IOException e) {
            System.err.println("Writer thread interrupted: " + e.getMessage());
        }
    }

    public void printReport() {
        long totalForwarded = 0;
        long totalDropped = 0;
        
        Map<AppType, Long> appPacketsTotal = new HashMap<>();
        Map<AppType, Long> appBytesTotal = new HashMap<>();
        Map<String, AppType> detectedDomainsTotal = new TreeMap<>();

        for (FastPath fp : fps) {
            totalForwarded += (fp.getProcessedCount() - fp.getDroppedCount());
            totalDropped += fp.getDroppedCount();

            for (Map.Entry<AppType, Long> entry : fp.getAppPackets().entrySet()) {
                appPacketsTotal.put(entry.getKey(), appPacketsTotal.getOrDefault(entry.getKey(), 0L) + entry.getValue());
            }

            for (Map.Entry<AppType, Long> entry : fp.getAppBytes().entrySet()) {
                appBytesTotal.put(entry.getKey(), appBytesTotal.getOrDefault(entry.getKey(), 0L) + entry.getValue());
            }

            detectedDomainsTotal.putAll(fp.getDetectedDomains());
        }

        System.out.println("\n╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                        ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:                %-30d ║\n", totalPacketsRead);
        System.out.printf("║ Total Bytes:                  %-30d ║\n", totalBytesRead);
        System.out.printf("║ TCP Packets:                  %-30d ║\n", tcpPackets);
        System.out.printf("║ UDP Packets:                  %-30d ║\n", udpPackets);
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Forwarded:                    %-30d ║\n", totalForwarded);
        System.out.printf("║ Dropped:                      %-30d ║\n", totalDropped);
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ THREAD STATISTICS                                             ║");
        for (LoadBalancer lb : lbs) {
            System.out.printf("║   LB%-2d dispatched:             %-30d ║\n", lb.getId(), lb.getDispatchedCount());
        }
        for (FastPath fp : fps) {
            System.out.printf("║   FP%-2d processed:              %-30d ║\n", fp.getId(), fp.getProcessedCount());
        }
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                   APPLICATION BREAKDOWN                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appPacketsTotal.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            AppType app = entry.getKey();
            long count = entry.getValue();
            double pct = totalPacketsRead > 0 ? (100.0 * count / totalPacketsRead) : 0.0;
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
        for (Map.Entry<String, AppType> entry : detectedDomainsTotal.entrySet()) {
            System.out.printf("  - %s -> %s\n", entry.getKey(), entry.getValue().toString());
        }
    }
}
