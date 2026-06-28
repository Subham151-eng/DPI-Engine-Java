package com.dpi.parser;

import java.nio.charset.StandardCharsets;

public class HTTPHostExtractor {
    public static String extract(byte[] payload, int offset, int length) {
        if (length < 16) return null;
        
        // Convert the beginning of payload to US_ASCII to look for request headers
        String dataStr = new String(payload, offset, length, StandardCharsets.US_ASCII);
        if (dataStr.startsWith("GET ") ||
            dataStr.startsWith("POST ") ||
            dataStr.startsWith("PUT ") ||
            dataStr.startsWith("DELETE ") ||
            dataStr.startsWith("HEAD ") ||
            dataStr.startsWith("OPTIONS ") ||
            dataStr.startsWith("CONNECT ")) {
            
            int hostPos = dataStr.indexOf("Host: ");
            if (hostPos == -1) {
                hostPos = dataStr.indexOf("host: ");
            }
            if (hostPos == -1) {
                hostPos = dataStr.indexOf("HOST: ");
            }
            
            if (hostPos != -1) {
                int valStart = hostPos + 6;
                int valEnd = dataStr.indexOf("\r", valStart);
                if (valEnd == -1) {
                    valEnd = dataStr.indexOf("\n", valStart);
                }
                if (valEnd != -1 && valEnd > valStart) {
                    String host = dataStr.substring(valStart, valEnd);
                    return host.trim();
                }
            }
        }
        
        return null;
    }
}
