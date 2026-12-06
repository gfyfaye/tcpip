#pragma once
#include <array>
#include <cstdint>
#include <unordered_map>

#include "ipv4.h" //brings in udp.h + tcp.h types

//state that lives for the whole program; only main.cpp uses this,
//lower layers get just the pieces they need passed in
struct StackContext {
    int fd = -1;
    uint32_t local_ip = 0;
    uint8_t local_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};

    //for arp, maps IP addr to MAC addr
    std::unordered_map<uint32_t, std::array<uint8_t, 6>> arp_table;
    //for udp, maps dst_port to a registered queue
    UdpSocketManager socket_manager;

    //for tcp, maps tcp connections to tcb state
    ConnectionTable connection_table;
};