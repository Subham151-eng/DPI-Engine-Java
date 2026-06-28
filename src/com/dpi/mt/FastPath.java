package com.dpi.mt;

import com.dpi.parser.HTTPHostExtractor;
import com.dpi.parser.PacketParser;
import com.dpi.parser.SNIExtractor;
import com.dpi.rules.RuleManager;
import com.dpi.types.AppType;
import com.dpi.types.FiveTuple;
import com.dpi.types.Flow;
import com.dpi.types.RawPacket;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.BlockingQueue;

public class FastPath implements Runnable {
    private final int id;
    private final BlockingQueue<RawPacket> inputQueue;
    private final BlockingQueue<RawPacket> outputQueue;
    private final RuleManager ruleManager;
    private final Map<FiveTuple, Flow> flows = new HashMap<>();

    // Thread-local stats
    private long processedCount = 0;
    private long droppedCount = 0;
    private long bytesProcessed = 0;
    private long bytesDropped = 0;

    private final Map<AppType, Long> appPackets = new HashMap<>();
    private final Map<AppType, Long> appBytes = new HashMap<>();
    private final Map<String, AppType> detectedDomains = new HashMap<>();

    public FastPath(int id, BlockingQueue<RawPacket> inputQueue, BlockingQueue<RawPacket> outputQueue, RuleManager ruleManager) {
        this.id = id;
        this.inputQueue = inputQueue;
        this.outputQueue = outputQueue;
        this.ruleManager = ruleManager;
    }

    @Override
    public void run() {
        try {
            while (true) {
                RawPacket pkt = inputQueue.take();
                if (pkt.isPoisonPill()) {
                    // Forward poison pill to writer thread to indicate this thread is done
                    outputQueue.put(pkt);
                    break;
                }

                processedCount++;
                bytesProcessed += pkt.getData().length;

                FiveTuple tuple = pkt.getTuple();
                Flow flow = flows.get(tuple);
                if (flow == null) {
                    flow = new Flow(tuple);
                    flows.put(tuple, flow);
                }

                flow.incrementPacketCount();
                flow.addBytes(pkt.getData().length);

                if (flow.getAppType() == AppType.UNKNOWN) {
                    classifyFlow(pkt, flow);
                }

                if (!flow.isBlocked()) {
                    if (ruleManager.isBlocked(tuple.getSrcIp(), flow.getAppType(), flow.getSni())) {
                        flow.setBlocked(true);
                    }
                }

                if (flow.isBlocked()) {
                    droppedCount++;
                    bytesDropped += pkt.getData().length;
                } else {
                    outputQueue.put(pkt);
                    if (flow.getSni() != null && !flow.getSni().isEmpty()) {
                        detectedDomains.put(flow.getSni(), flow.getAppType());
                    }
                }

                appPackets.put(flow.getAppType(), appPackets.getOrDefault(flow.getAppType(), 0L) + 1);
                appBytes.put(flow.getAppType(), appBytes.getOrDefault(flow.getAppType(), 0L) + pkt.getData().length);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void classifyFlow(RawPacket pkt, Flow flow) {
        FiveTuple tuple = pkt.getTuple();
        if (tuple.getSrcPort() == 53 || tuple.getDstPort() == 53) {
            flow.setAppType(AppType.DNS);
            return;
        }

        PacketParser.ParsedPacket parsed = new PacketParser.ParsedPacket();
        if (!PacketParser.parse(pkt, parsed)) {
            return;
        }

        if (parsed.hasTcp) {
            if (parsed.destPort == 443 && parsed.payloadLength > 5) {
                String sni = SNIExtractor.extract(pkt.getData(), parsed.payloadOffset, parsed.payloadLength);
                if (sni != null) {
                    flow.setSni(sni);
                    flow.setAppType(AppType.sniToAppType(sni));
                } else {
                    flow.setAppType(AppType.HTTPS);
                }
            } else if (parsed.destPort == 80 && parsed.payloadLength > 5) {
                String host = HTTPHostExtractor.extract(pkt.getData(), parsed.payloadOffset, parsed.payloadLength);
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
    }

    public int getId() { return id; }
    public long getProcessedCount() { return processedCount; }
    public long getDroppedCount() { return droppedCount; }
    public long getBytesProcessed() { return bytesProcessed; }
    public long getBytesDropped() { return bytesDropped; }
    public Map<AppType, Long> getAppPackets() { return appPackets; }
    public Map<AppType, Long> getAppBytes() { return appBytes; }
    public Map<String, AppType> getDetectedDomains() { return detectedDomains; }
}
