#pragma once
#include <string>
#include <cstdint>
#include <functional>

enum class AppType {
    UNKNOWN,
    HTTP,
    HTTPS,
    DNS,
    GOOGLE,
    YOUTUBE,
    FACEBOOK,
    GITHUB,
    TIKTOK
};

struct FiveTuple {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;

    bool operator==(const FiveTuple& other) const {
        return src_ip == other.src_ip &&
               dst_ip == other.dst_ip &&
               src_port == other.src_port &&
               dst_port == other.dst_port &&
               protocol == other.protocol;
    }
};

namespace std {
    template <>
    struct hash<FiveTuple> {
        size_t operator()(const FiveTuple& t) const {
            // Using a simple combined hash approach
            return hash<uint32_t>()(t.src_ip) ^
                   (hash<uint32_t>()(t.dst_ip) << 1) ^
                   (hash<uint16_t>()(t.src_port) << 2) ^
                   (hash<uint16_t>()(t.dst_port) << 3) ^
                   (hash<uint8_t>()(t.protocol) << 4);
        }
    };
}

std::string appTypeToString(AppType type);
AppType sniToAppType(const std::string& sni);
std::string ipToString(uint32_t ip);
uint32_t stringToIp(const std::string& ip_str);
