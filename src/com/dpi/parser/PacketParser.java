package com.dpi.parser;

import com.dpi.types.FiveTuple;
import com.dpi.types.RawPacket;

public class PacketParser {
    public static class ParsedPacket {
        public String srcMac;
        public String destMac;
        public String srcIp;
        public String destIp;
        public int srcIpNum;
        public int destIpNum;
        public int srcPort;
        public int destPort;
        public int protocol;
        public boolean hasTcp;
        public boolean hasUdp;
        public int payloadOffset;
        public int payloadLength;
    }

    public static boolean parse(RawPacket raw, ParsedPacket parsed) {
        byte[] data = raw.getData();
        int len = data.length;

        if (len < 14) return false;

        // Ethernet MAC addresses
        parsed.destMac = formatMac(data, 0);
        parsed.srcMac = formatMac(data, 6);

        int etherType = ((data[12] & 0xFF) << 8) | (data[13] & 0xFF);
        if (etherType != 0x0800) {
            // Only support IPv4
            return false;
        }

        if (len < 14 + 20) return false;

        // IPv4 Header
        int ipOffset = 14;
        int version = (data[ipOffset] & 0xFF) >> 4;
        int ihl = data[ipOffset] & 0x0F;
        int ipHeaderLen = ihl * 4;

        if (version != 4 || len < ipOffset + ipHeaderLen) return false;

        parsed.protocol = data[ipOffset + 9] & 0xFF;
        parsed.srcIpNum = readIntBE(data, ipOffset + 12);
        parsed.destIpNum = readIntBE(data, ipOffset + 16);

        parsed.srcIp = FiveTuple.ipToString(parsed.srcIpNum);
        parsed.destIp = FiveTuple.ipToString(parsed.destIpNum);

        parsed.hasTcp = false;
        parsed.hasUdp = false;
        parsed.payloadOffset = 0;
        parsed.payloadLength = 0;

        int transportOffset = ipOffset + ipHeaderLen;

        if (parsed.protocol == 6) { // TCP
            if (len < transportOffset + 20) return false;
            parsed.srcPort = readShortBE(data, transportOffset);
            parsed.destPort = readShortBE(data, transportOffset + 2);
            
            int tcpOffsetFlags = data[transportOffset + 12] & 0xFF;
            int tcpHeaderLen = ((tcpOffsetFlags >> 4) & 0x0F) * 4;
            
            if (len < transportOffset + tcpHeaderLen) return false;
            
            parsed.hasTcp = true;
            parsed.payloadOffset = transportOffset + tcpHeaderLen;
            parsed.payloadLength = len - parsed.payloadOffset;
            return true;
        } else if (parsed.protocol == 17) { // UDP
            if (len < transportOffset + 8) return false;
            parsed.srcPort = readShortBE(data, transportOffset);
            parsed.destPort = readShortBE(data, transportOffset + 2);
            
            parsed.hasUdp = true;
            parsed.payloadOffset = transportOffset + 8;
            parsed.payloadLength = len - parsed.payloadOffset;
            return true;
        }

        return false;
    }

    private static String formatMac(byte[] data, int offset) {
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x",
            data[offset] & 0xFF,
            data[offset + 1] & 0xFF,
            data[offset + 2] & 0xFF,
            data[offset + 3] & 0xFF,
            data[offset + 4] & 0xFF,
            data[offset + 5] & 0xFF
        );
    }

    private static int readShortBE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    private static int readIntBE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 24) |
               ((data[offset + 1] & 0xFF) << 16) |
               ((data[offset + 2] & 0xFF) << 8) |
               (data[offset + 3] & 0xFF);
    }
}
