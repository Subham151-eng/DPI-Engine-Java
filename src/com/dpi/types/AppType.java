package com.dpi.types;

public enum AppType {
    UNKNOWN,
    HTTP,
    HTTPS,
    DNS,
    GOOGLE,
    YOUTUBE,
    FACEBOOK,
    GITHUB,
    TIKTOK;

    public static AppType sniToAppType(String sni) {
        if (sni == null) return UNKNOWN;
        String lower = sni.toLowerCase();
        if (lower.contains("youtube")) return YOUTUBE;
        if (lower.contains("facebook")) return FACEBOOK;
        if (lower.contains("google")) return GOOGLE;
        if (lower.contains("github")) return GITHUB;
        if (lower.contains("tiktok")) return TIKTOK;
        return HTTPS; // Default for TLS
    }

    @Override
    public String toString() {
        switch (this) {
            case UNKNOWN: return "Unknown";
            case HTTP: return "HTTP";
            case HTTPS: return "HTTPS";
            case DNS: return "DNS";
            case GOOGLE: return "Google";
            case YOUTUBE: return "YouTube";
            case FACEBOOK: return "Facebook";
            case GITHUB: return "GitHub";
            case TIKTOK: return "TikTok";
            default: return "Unknown";
        }
    }
}
