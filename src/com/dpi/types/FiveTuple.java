package com.dpi.types;

import java.util.Objects;

public class FiveTuple {
    private final int srcIp;     // Unsigned IP stored in int
    private final int dstIp;     // Unsigned IP stored in int
    private final int srcPort;   // Port (0-65535) stored in int
    private final int dstPort;   // Port (0-65535) stored in int
    private final int protocol;  // Protocol stored in int

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort & 0xFFFF;
        this.dstPort = dstPort & 0xFFFF;
        this.protocol = protocol & 0xFF;
    }

    public int getSrcIp() { return srcIp; }
    public int getDstIp() { return dstIp; }
    public int getSrcPort() { return srcPort; }
    public int getDstPort() { return dstPort; }
    public int getProtocol() { return protocol; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        FiveTuple fiveTuple = (FiveTuple) o;
        return srcIp == fiveTuple.srcIp &&
               dstIp == fiveTuple.dstIp &&
               srcPort == fiveTuple.srcPort &&
               dstPort == fiveTuple.dstPort &&
               protocol == fiveTuple.protocol;
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcIp, dstIp, srcPort, dstPort, protocol);
    }

    public static String ipToString(int ip) {
        return ((ip >> 24) & 0xFF) + "." +
               ((ip >> 16) & 0xFF) + "." +
               ((ip >> 8) & 0xFF) + "." +
               (ip & 0xFF);
    }

    public static int stringToIp(String ipStr) {
        String[] parts = ipStr.split("\\.");
        int ip = 0;
        for (int i = 0; i < 4; i++) {
            int part = Integer.parseInt(parts[i]);
            ip |= (part << (24 - (8 * i)));
        }
        return ip;
    }

    @Override
    public String toString() {
        return "[" + ipToString(srcIp) + ":" + srcPort + " -> " +
               ipToString(dstIp) + ":" + dstPort + " (" + protocol + ")]";
    }
}
