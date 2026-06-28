package com.dpi.types;

public class RawPacket {
    public static class Header {
        public final int tsSec;
        public final int tsUsec;
        public final int inclLen;
        public final int origLen;

        public Header(int tsSec, int tsUsec, int inclLen, int origLen) {
            this.tsSec = tsSec;
            this.tsUsec = tsUsec;
            this.inclLen = inclLen;
            this.origLen = origLen;
        }
    }

    private final Header header;
    private final byte[] data;
    
    private FiveTuple tuple;
    private int hashVal;
    private boolean isPoisonPill = false;

    public RawPacket(Header header, byte[] data) {
        this.header = header;
        this.data = data;
    }

    private RawPacket(boolean isPoisonPill) {
        this.header = null;
        this.data = null;
        this.isPoisonPill = isPoisonPill;
    }

    public static RawPacket createPoisonPill() {
        return new RawPacket(true);
    }

    public boolean isPoisonPill() {
        return isPoisonPill;
    }

    public Header getHeader() { return header; }
    public byte[] getData() { return data; }

    public FiveTuple getTuple() { return tuple; }
    public void setTuple(FiveTuple tuple) {
        this.tuple = tuple;
        if (tuple != null) {
            this.hashVal = tuple.hashCode();
        }
    }

    public int getHashVal() { return hashVal; }
}
