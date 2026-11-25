#pragma once
#include <cstdint>
#include <iostream>


#include "checksum.h"
#include "debug.h"
#include "udp.h"
#include "timing.h"

#pragma pack(push, 1)

struct Ipv4Header {
        uint8_t version_ihl;
        uint8_t  tos;
        uint16_t total_length;
        uint16_t id;
        uint16_t flags_offset;
        uint8_t ttl;
        uint8_t protocol;
        uint16_t checksum;
        uint32_t sourceIP;
        uint32_t destIP;
    //options go here
};
#pragma pack(pop)

#include "tcp.h"

void handle_ipv4 (int fd, uint8_t* packet, ssize_t n, uint8_t* local_mac, EthernetHeader* eth, UdpSocketManager& socket_manager, ConnectionTable& connection_table, PacketTimes& times) {

    if ( n < static_cast<ssize_t>(sizeof(Ipv4Header))) {
        LOG("Packet too short to contain an IPv4 Packet");
        return;
    }

    //cast buffer onto Ipv4Header
    Ipv4Header* ip = reinterpret_cast<Ipv4Header*>(packet);

    uint8_t version = ip->version_ihl >> 4;
    uint8_t ihl = ip->version_ihl & 0x0F;
    uint32_t src_ip = ip->sourceIP; //unconverted to match host
    uint32_t dest_ip = ip->destIP; //unconverted to match host

    //sanity check
    if (version != 4) {
        return;
    }

    uint32_t real_length = 4 * ihl;

    if (static_cast<ssize_t>(real_length) > n) {
        return;
    }
    
    bool checksum_result = (fold_and_verify(sum_words(packet, real_length, 0)));

    if (!checksum_result) {
        return;
    }

    LOG("ttl: " << static_cast<int>(ip->ttl));
    LOG("protocol: " << static_cast<int>(ip->protocol));
    LOG("real length: " << real_length);
    LOG("source IP: " << src_ip);
    LOG("dest IP: " << dest_ip);

    times.ip_time = now_ns() - times.start;

    if (ip->protocol == 17) {
        handle_udp(packet + real_length, n - static_cast<ssize_t>(real_length), socket_manager, times);
    }

    if (ip->protocol == 6) {
        handle_tcp(fd, packet + real_length, n - static_cast<ssize_t>(real_length), src_ip, dest_ip, local_mac, eth, ip, connection_table, times);
    }
}