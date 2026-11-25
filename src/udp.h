#pragma once
#include <span>
#include <cstdint>
#include <unordered_map>
#include <memory>
#include <iostream>
#include <arpa/inet.h>

#include "checksum.h"
#include "debug.h"
#include "spsc_queue.h"
#include "timing.h"
#pragma pack(push, 1)

struct UdpHeader {
    uint16_t source_port;
    uint16_t dest_port;
    uint16_t length;
    uint16_t checksum;
};
#pragma pack(pop)

constexpr size_t UDP_QUEUE_CAPACITY = 1024;
using UdpQueue = SPSCQueue<std::span<const uint8_t>, UDP_QUEUE_CAPACITY>;
using UdpSocketManager = std::unordered_map<uint16_t, std::unique_ptr<UdpQueue>>;

void handle_udp (const uint8_t* packet, ssize_t n, UdpSocketManager& socket_manager, PacketTimes& times) {

    if (static_cast<ssize_t>(sizeof(UdpHeader)) > n) {
        LOG("Packet too short to contain a UDP Packet");
        return;
    }
    LOG("UDP");

    const UdpHeader* udp = reinterpret_cast<const UdpHeader*>(packet);

    uint16_t source_port = ntohs(udp->source_port);
    uint16_t dest_port = ntohs(udp->dest_port);

    if (ntohs(udp->length) < sizeof(UdpHeader)) {
        return;
    }
    uint16_t payload_length = ntohs(udp->length) - sizeof(UdpHeader);
    const uint8_t* payload_ptr = packet + sizeof(UdpHeader);

    std::span<const uint8_t> payload(payload_ptr, payload_length);

    auto it = socket_manager.find(dest_port);
    if (it != socket_manager.end()) {
        it->second->push(payload);
    }

    times.l4_time = now_ns() - times.start;
}