#include "types.h"
#include <sstream>
#include <iomanip>

std::string appTypeToString(AppType type) {
    switch (type) {
        case AppType::UNKNOWN: return "Unknown";
        case AppType::HTTP: return "HTTP";
        case AppType::HTTPS: return "HTTPS";
        case AppType::DNS: return "DNS";
        case AppType::GOOGLE: return "Google";
        case AppType::YOUTUBE: return "YouTube";
        case AppType::FACEBOOK: return "Facebook";
        case AppType::GITHUB: return "GitHub";
        case AppType::TIKTOK: return "TikTok";
        default: return "Unknown";
    }
}

AppType sniToAppType(const std::string& sni) {
    // Substring matching as described in the requirements
    if (sni.find("youtube") != std::string::npos) return AppType::YOUTUBE;
    if (sni.find("facebook") != std::string::npos) return AppType::FACEBOOK;
    if (sni.find("google") != std::string::npos) return AppType::GOOGLE;
    if (sni.find("github") != std::string::npos) return AppType::GITHUB;
    if (sni.find("tiktok") != std::string::npos) return AppType::TIKTOK;
    return AppType::HTTPS; // Default to HTTPS for general SNI traffic
}

std::string ipToString(uint32_t ip) {
    // Construct IP string from Host Byte Order
    std::stringstream ss;
    ss << ((ip >> 24) & 0xFF) << "."
       << ((ip >> 16) & 0xFF) << "."
       << ((ip >> 8) & 0xFF) << "."
       << (ip & 0xFF);
    return ss.str();
}

uint32_t stringToIp(const std::string& ip_str) {
    std::stringstream ss(ip_str);
    std::string segment;
    uint32_t ip = 0;
    int shift = 24;
    while (std::getline(ss, segment, '.')) {
        if (!segment.empty() && shift >= 0) {
            ip |= (std::stoi(segment) << shift);
            shift -= 8;
        }
    }
    return ip;
}
