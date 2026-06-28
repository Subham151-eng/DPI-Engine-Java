package com.dpi.rules;

import com.dpi.types.AppType;
import com.dpi.types.FiveTuple;
import java.util.HashSet;
import java.util.Set;

public class RuleManager {
    private final Set<Integer> blockedIps = new HashSet<>();
    private final Set<AppType> blockedApps = new HashSet<>();
    private final Set<String> blockedDomains = new HashSet<>();

    public synchronized void blockIp(int ip) {
        blockedIps.add(ip);
    }

    public synchronized void blockIp(String ipStr) {
        try {
            blockIp(FiveTuple.stringToIp(ipStr));
        } catch (Exception e) {
            System.err.println("Invalid IP to block: " + ipStr);
        }
    }

    public synchronized void blockApp(AppType app) {
        blockedApps.add(app);
    }

    public synchronized void blockApp(String appStr) {
        String lower = appStr.toLowerCase();
        switch (lower) {
            case "youtube": blockApp(AppType.YOUTUBE); break;
            case "facebook": blockApp(AppType.FACEBOOK); break;
            case "google": blockApp(AppType.GOOGLE); break;
            case "github": blockApp(AppType.GITHUB); break;
            case "tiktok": blockApp(AppType.TIKTOK); break;
            case "http": blockApp(AppType.HTTP); break;
            case "https": blockApp(AppType.HTTPS); break;
            case "dns": blockApp(AppType.DNS); break;
            default:
                System.err.println("Unknown application rule: " + appStr);
        }
    }

    public synchronized void blockDomain(String domain) {
        blockedDomains.add(domain.toLowerCase());
    }

    public synchronized boolean isBlocked(int srcIp, AppType app, String sni) {
        if (blockedIps.contains(srcIp)) return true;
        if (blockedApps.contains(app)) return true;
        if (sni != null && !sni.isEmpty()) {
            String lowerSni = sni.toLowerCase();
            for (String domain : blockedDomains) {
                if (lowerSni.contains(domain)) {
                    return true;
                }
            }
        }
        return false;
    }
}
