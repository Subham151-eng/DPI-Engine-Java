package com.dpi.mt;

import com.dpi.types.RawPacket;
import java.util.List;
import java.util.concurrent.BlockingQueue;

public class LoadBalancer implements Runnable {
    private final int id;
    private final BlockingQueue<RawPacket> inputQueue;
    private final List<BlockingQueue<RawPacket>> fpQueues;
    private final int numFps;
    private long dispatchedCount = 0;

    public LoadBalancer(int id, BlockingQueue<RawPacket> inputQueue, List<BlockingQueue<RawPacket>> fpQueues) {
        this.id = id;
        this.inputQueue = inputQueue;
        this.fpQueues = fpQueues;
        this.numFps = fpQueues.size();
    }

    @Override
    public void run() {
        try {
            while (true) {
                RawPacket pkt = inputQueue.take();
                if (pkt.isPoisonPill()) {
                    break;
                }

                dispatchedCount++;

                // Consistent hashing: route to FastPath based on the hash of FiveTuple
                // Use absolute value (mask with MAX_VALUE) to prevent negative indexes
                int fpIndex = (pkt.getHashVal() & Integer.MAX_VALUE) % numFps;
                fpQueues.get(fpIndex).put(pkt);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public int getId() { return id; }
    public long getDispatchedCount() { return dispatchedCount; }
}
