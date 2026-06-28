#pragma once
#include <string>
#include <vector>
#include <fstream>
#include <cstdint>

struct PcapGlobalHeader {
    uint32_t magic_number;   // 0xa1b2c3d4 or 0xd4c3b2a1
    uint16_t version_major;  // Usually 2
    uint16_t version_minor;  // Usually 4
    int32_t  thiszone;       // GMT to local correction
    uint32_t sigfigs;        // Accuracy of timestamps
    uint32_t snaplen;        // Max length of captured packets, in octets
    uint32_t network;        // Data link type (1 = Ethernet)
};

struct PcapPacketHeader {
    uint32_t ts_sec;         // Timestamp (seconds)
    uint32_t ts_usec;        // Timestamp (microseconds)
    uint32_t incl_len;       // Number of octets of packet saved in file
    uint32_t orig_len;       // Actual length of packet
};

struct RawPacket {
    PcapPacketHeader header;
    std::vector<uint8_t> data;
};

class PcapReader {
public:
    PcapReader();
    ~PcapReader();
    
    bool open(const std::string& filename);
    bool readNextPacket(RawPacket& packet);
    void close();
    
    const PcapGlobalHeader& getGlobalHeader() const { return global_header_; }

private:
    std::ifstream file_;
    PcapGlobalHeader global_header_;
    bool is_little_endian_;
    bool swap_needed_;
};

class PcapWriter {
public:
    PcapWriter();
    ~PcapWriter();
    
    bool open(const std::string& filename, const PcapGlobalHeader& ref_header);
    bool writePacket(const PcapPacketHeader& header, const std::vector<uint8_t>& data);
    bool writePacket(const RawPacket& packet);
    void close();

private:
    std::ofstream file_;
};
