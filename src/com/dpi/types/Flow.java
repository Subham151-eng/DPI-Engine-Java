package com.dpi.types;

public class Flow {
    private final FiveTuple tuple;
    private String sni = "";
    private AppType appType = AppType.UNKNOWN;
    private boolean blocked = false;
    private long packetCount = 0;
    private long byteCount = 0;

    public Flow(FiveTuple tuple) {
        this.tuple = tuple;
    }

    public FiveTuple getTuple() { return tuple; }
    
    public String getSni() { return sni; }
    public void setSni(String sni) { this.sni = sni; }

    public AppType getAppType() { return appType; }
    public void setAppType(AppType appType) { this.appType = appType; }

    public boolean isBlocked() { return blocked; }
    public void setBlocked(boolean blocked) { this.blocked = blocked; }

    public long getPacketCount() { return packetCount; }
    public void incrementPacketCount() { this.packetCount++; }

    public long getByteCount() { return byteCount; }
    public void addBytes(long bytes) { this.byteCount += bytes; }
}
