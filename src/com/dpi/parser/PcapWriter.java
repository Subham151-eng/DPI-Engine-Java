package com.dpi.parser;

import com.dpi.types.RawPacket;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class PcapWriter implements AutoCloseable {
    private FileOutputStream out;
    private ByteOrder byteOrder = ByteOrder.BIG_ENDIAN;

    public void open(String filename, byte[] globalHeaderBytes) throws IOException {
        out = new FileOutputStream(filename);
        out.write(globalHeaderBytes);

        // Detect endianness from the global header to write packet headers in the same format
        ByteBuffer checkBuf = ByteBuffer.wrap(globalHeaderBytes).order(ByteOrder.BIG_ENDIAN);
        int magic = checkBuf.getInt(0);
        if (magic == 0xd4c3b2a1) {
            byteOrder = ByteOrder.LITTLE_ENDIAN;
        } else {
            byteOrder = ByteOrder.BIG_ENDIAN;
        }
    }

    public synchronized void writePacket(RawPacket packet) throws IOException {
        if (out == null || packet == null || packet.isPoisonPill()) return;
        
        RawPacket.Header header = packet.getHeader();
        byte[] headerBytes = new byte[16];
        ByteBuffer buf = ByteBuffer.wrap(headerBytes).order(byteOrder);
        
        buf.putInt(0, header.tsSec);
        buf.putInt(4, header.tsUsec);
        buf.putInt(8, header.inclLen);
        buf.putInt(12, header.origLen);
        
        out.write(headerBytes);
        out.write(packet.getData());
    }

    @Override
    public void close() throws IOException {
        if (out != null) {
            out.close();
            out = null;
        }
    }
}
