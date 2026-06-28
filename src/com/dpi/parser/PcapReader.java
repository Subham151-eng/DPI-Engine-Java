package com.dpi.parser;

import com.dpi.types.RawPacket;
import java.io.DataInputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class PcapReader implements AutoCloseable {
    private DataInputStream in;
    private boolean swapEndian = false;
    private int snaplen;
    private int network;
    private final byte[] globalHeaderBytes = new byte[24];

    public void open(String filename) throws IOException {
        in = new DataInputStream(new FileInputStream(filename));
        in.readFully(globalHeaderBytes);
        
        ByteBuffer buf = ByteBuffer.wrap(globalHeaderBytes).order(ByteOrder.BIG_ENDIAN);
        int magic = buf.getInt(0);
        
        if (magic == 0xa1b2c3d4) {
            swapEndian = false;
        } else if (magic == 0xd4c3b2a1) {
            swapEndian = true;
        } else {
            throw new IOException("Invalid PCAP magic number: " + Integer.toHexString(magic));
        }
        
        snaplen = readInt(buf, 16);
        network = readInt(buf, 20);
    }

    public RawPacket readNextPacket() throws IOException {
        if (in == null) return null;
        
        byte[] headerBytes = new byte[16];
        int bytesRead = in.read(headerBytes);
        if (bytesRead == -1) return null;
        if (bytesRead < 16) {
            return null; // Incomplete packet header at EOF
        }
        
        ByteBuffer buf = ByteBuffer.wrap(headerBytes);
        int tsSec = readInt(buf, 0);
        int tsUsec = readInt(buf, 4);
        int inclLen = readInt(buf, 8);
        int origLen = readInt(buf, 12);
        
        if (inclLen < 0 || inclLen > 65535) {
            return null; // Safety check for corrupted packets
        }
        
        byte[] data = new byte[inclLen];
        in.readFully(data);
        
        RawPacket.Header header = new RawPacket.Header(tsSec, tsUsec, inclLen, origLen);
        return new RawPacket(header, data);
    }

    public byte[] getGlobalHeaderBytes() {
        return globalHeaderBytes;
    }

    private int readInt(ByteBuffer buf, int offset) {
        if (swapEndian) {
            return Integer.reverseBytes(buf.getInt(offset));
        } else {
            return buf.getInt(offset);
        }
    }

    @Override
    public void close() throws IOException {
        if (in != null) {
            in.close();
            in = null;
        }
    }
}
