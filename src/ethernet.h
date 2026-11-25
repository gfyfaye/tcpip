#pragma once
#include <stdio.h>
#include <iostream>
#include <cstdint>
#include <fcntl.h>
#include <cstring>
#include <unistd.h>
#include <iomanip>
#include <string>

#include "debug.h"

#pragma pack(push, 1)
struct EthernetHeader {
    uint8_t dst_mac[6];
    uint8_t src_mac[6];
    uint16_t ethertype;
};
#pragma pack(pop)

//format a MAC as "aa:bb:cc:dd:ee:ff" for LOG()
std::string mac_str(const uint8_t* mac) {
    char out[18];
    std::snprintf(out, sizeof(out), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return out;
}