#include "pcap_reader.h"
#include <iostream>

// Helper functions for byte swapping if we read a PCAP with swapped endianness
inline uint32_t swap32(uint32_t val) {
    return ((val << 24) & 0xff000000) |
           ((val << 8)  & 0x00ff0000) |
           ((val >> 8)  & 0x0000ff00) |
           ((val >> 24) & 0x000000ff);
}

inline uint16_t swap16(uint16_t val) {
    return ((val << 8) & 0xff00) | ((val >> 8) & 0x00ff);
}

PcapReader::PcapReader() : is_little_endian_(true), swap_needed_(false) {}

PcapReader::~PcapReader() {
    close();
}

bool PcapReader::open(const std::string& filename) {
    file_.open(filename, std::ios::binary);
    if (!file_.is_open()) return false;

    file_.read(reinterpret_cast<char*>(&global_header_), sizeof(PcapGlobalHeader));
    if (file_.gcount() != sizeof(PcapGlobalHeader)) return false;

    // Detect endianness and swap if necessary
    if (global_header_.magic_number == 0xa1b2c3d4) {
        // Native Host-Byte Order (assuming host is standard standard big-endian, or standard format)
        swap_needed_ = false;
    } else if (global_header_.magic_number == 0xd4c3b2a1) {
        // Swapped format
        swap_needed_ = true;
        global_header_.magic_number = swap32(global_header_.magic_number);
        global_header_.version_major = swap16(global_header_.version_major);
        global_header_.version_minor = swap16(global_header_.version_minor);
        global_header_.thiszone = static_cast<int32_t>(swap32(static_cast<uint32_t>(global_header_.thiszone)));
        global_header_.sigfigs = swap32(global_header_.sigfigs);
        global_header_.snaplen = swap32(global_header_.snaplen);
        global_header_.network = swap32(global_header_.network);
    } else {
        // Invalid or unsupported magic number
        return false;
    }
    return true;
}

bool PcapReader::readNextPacket(RawPacket& packet) {
    if (!file_.is_open() || file_.eof()) return false;

    file_.read(reinterpret_cast<char*>(&packet.header), sizeof(PcapPacketHeader));
    if (file_.gcount() != sizeof(PcapPacketHeader)) return false;

    if (swap_needed_) {
        packet.header.ts_sec = swap32(packet.header.ts_sec);
        packet.header.ts_usec = swap32(packet.header.ts_usec);
        packet.header.incl_len = swap32(packet.header.incl_len);
        packet.header.orig_len = swap32(packet.header.orig_len);
    }

    packet.data.resize(packet.header.incl_len);
    if (packet.header.incl_len > 0) {
        file_.read(reinterpret_cast<char*>(packet.data.data()), packet.header.incl_len);
        return file_.gcount() == packet.header.incl_len;
    }
    return true;
}

void PcapReader::close() {
    if (file_.is_open()) {
        file_.close();
    }
}

PcapWriter::PcapWriter() {}

PcapWriter::~PcapWriter() {
    close();
}

bool PcapWriter::open(const std::string& filename, const PcapGlobalHeader& ref_header) {
    file_.open(filename, std::ios::binary);
    if (!file_.is_open()) return false;

    // Write global header in standard format matching the input capture
    file_.write(reinterpret_cast<const char*>(&ref_header), sizeof(PcapGlobalHeader));
    return file_.good();
}

bool PcapWriter::writePacket(const PcapPacketHeader& header, const std::vector<uint8_t>& data) {
    if (!file_.is_open()) return false;

    // Use a temporary header variable to hold standard network format or matching system endianness
    PcapPacketHeader tmp_hdr = header;

    file_.write(reinterpret_cast<const char*>(&tmp_hdr), sizeof(PcapPacketHeader));
    if (!data.empty()) {
        file_.write(reinterpret_cast<const char*>(data.data()), data.size());
    }
    return file_.good();
}

bool PcapWriter::writePacket(const RawPacket& packet) {
    return writePacket(packet.header, packet.data);
}

void PcapWriter::close() {
    if (file_.is_open()) {
        file_.close();
    }
}
