package com.dpi.parser;

import java.nio.charset.StandardCharsets;

public class SNIExtractor {
    public static String extract(byte[] payload, int offset, int length) {
        if (length < 44) return null; // Minimum Client Hello payload size
        
        // 1. Verify TLS Record Header
        // Content type: 0x16 (Handshake)
        if ((payload[offset] & 0xFF) != 0x16) return null;
        // Version: major version must be 3 (TLS 1.0+)
        if ((payload[offset + 1] & 0xFF) != 0x03) return null;
        
        // 2. Verify Handshake Layer
        // Handshake type: 0x01 (Client Hello)
        if ((payload[offset + 5] & 0xFF) != 0x01) return null;
        
        int curr = offset + 43; // Skip TLS Record (5) + Handshake Header (4) + Version (2) + Random (32) = 43
        int end = offset + length;
        
        // Skip Session ID
        if (curr >= end) return null;
        int sessionLen = payload[curr] & 0xFF;
        curr += 1 + sessionLen;
        
        // Skip Cipher Suites
        if (curr + 2 > end) return null;
        int cipherLen = readShortBE(payload, curr);
        curr += 2 + cipherLen;
        
        // Skip Compression Methods
        if (curr >= end) return null;
        int compLen = payload[curr] & 0xFF;
        curr += 1 + compLen;
        
        // Read Extensions Length
        if (curr + 2 > end) return null;
        int extLen = readShortBE(payload, curr);
        curr += 2;
        
        int extEnd = curr + extLen;
        if (extEnd > end) extEnd = end;
        
        // Iterate through extensions to find SNI (0x0000)
        while (curr + 4 <= extEnd) {
            int extType = readShortBE(payload, curr);
            int extDataLen = readShortBE(payload, curr + 2);
            curr += 4;
            
            if (curr + extDataLen > extEnd) return null;
            
            if (extType == 0x0000) { // SNI
                if (extDataLen < 5) return null;
                int listLen = readShortBE(payload, curr);
                int nameType = payload[curr + 2] & 0xFF;
                if (nameType != 0x00) return null; // Not Host Name
                int nameLen = readShortBE(payload, curr + 3);
                if (curr + 5 + nameLen > extEnd) return null;
                
                return new String(payload, curr + 5, nameLen, StandardCharsets.US_ASCII);
            }
            
            curr += extDataLen;
        }
        
        return null;
    }

    private static int readShortBE(byte[] payload, int index) {
        return ((payload[index] & 0xFF) << 8) | (payload[index + 1] & 0xFF);
    }
}
