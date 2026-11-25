#include <stdio.h>
#include <iostream>
#include <cstdint>
#include <fcntl.h>
#include <cstring>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <iomanip>
#include <arpa/inet.h> 
#include <unordered_map>
#include <array>
#include <csignal>

#include "ethernet.h"
#include "arp.h"
#include "ipv4.h"
#include "timing.h"

constexpr size_t BUFFER_SIZE = 2048;

void on_sigint(int) {} //does nothing, allows ctrl C to interupt read

void handle_frame(int fd, uint8_t* buf, ssize_t n, uint32_t local_ip, uint8_t* local_mac, std::unordered_map<uint32_t, std::array<uint8_t, 6>>& arp_table, UdpSocketManager& socket_manager, ConnectionTable& connection_table, PacketTimes& times) {
    if (n < static_cast<ssize_t>(sizeof(EthernetHeader))) {
        LOG("Packet too short to contain a valid Ethernet header");
        return;
    }
    
    EthernetHeader* eth = reinterpret_cast<EthernetHeader*>(buf);

    uint16_t ethertype = ntohs(eth->ethertype);

    LOG("------------------------- NEW FRAME");
    LOG("In handle_frame: Dest MAC addr: " << mac_str(eth->dst_mac));
    LOG("In handle_frame: SRC MAC addr: " << mac_str(eth->src_mac));
    LOG("In handle_frame: Ethertype: " << std::hex << std::setw(4) << std::setfill('0') << ethertype << std::dec);
    
    times.eth_time = now_ns() - times.start;

    if (ethertype == 0x0806) {
        handle_arp(fd, buf, eth, n, local_ip, local_mac, arp_table);
    }
    else if (ethertype == 0x0800) {
        handle_ipv4(fd, buf + sizeof(EthernetHeader), n - static_cast<ssize_t>(sizeof(EthernetHeader)), local_mac, eth, socket_manager, connection_table, times);
    }
}

int main() {
    
    TimeHandle time_handle;
    struct sigaction sa{};
    sa.sa_handler = on_sigint;
    sigaction(SIGINT, &sa, nullptr);

    //for arp
    std::unordered_map<uint32_t, std::array<uint8_t, 6>> arp_table; //map to store IP addr --> MAC addr
    arp_table.reserve(64);

    //for udp
    UdpSocketManager socket_manager; //maps dst_port to a registered queue
    socket_manager.reserve(64);
    //register a port
    socket_manager[9000] = std::make_unique<UdpQueue>();
    
    //for tcp
    ConnectionTable connection_table; //maps tcp connection to tcb state
    connection_table.reserve(64);
    
    int fd = open("/dev/net/tun", O_RDWR);

    if (fd == -1) {
        perror("Error opening file\n");
        return 1;
    }

    //request TAP device named tap0
    struct ifreq ifr;
    std::memset(&ifr, 0, sizeof(ifr));

    //provide l2 Ethernet frames not l3 IP packets + don't prepend the 4-byte 'packet info' struct
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI; 

    std::memcpy(ifr.ifr_name, "tap0", 5);

    if (ioctl(fd, TUNSETIFF, reinterpret_cast<void*>(&ifr)) < 0) {
        perror("Failed to configure TAP interface via ioctl.\n");
        close(fd);
        return 1;
    }
    //claim an IP address
    uint32_t local_ip = inet_addr("10.0.0.5");
    uint8_t local_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};

    //read stream
    uint8_t buffer[BUFFER_SIZE];


    while (true) {
        //to store times for this packet
        PacketTimes times{};
    
        std::memset(buffer, 0, BUFFER_SIZE);
        
        ssize_t bytes_read = read(fd, buffer, BUFFER_SIZE);

        if (bytes_read == -1) {
            std::cerr << "Read error on TAP interface\n";
            break;
        }

        if (bytes_read == 0) {
            std::cout << "TAP interface closed connection\n";
            break;
        }
        times.start = now_ns();
        times.size = bytes_read;
        handle_frame(fd, buffer, bytes_read, local_ip, local_mac, arp_table, socket_manager, connection_table, times);

        time_handle.record(times);

        //for udp
        auto& q = socket_manager[9000];
        while (auto payload = q->pop()) {
            std::cout << "port 9000 got: ";
            std::cout.write(reinterpret_cast<const char*>(payload->data()), payload->size());
            std::cout << std::endl;
        }

        for (auto& [key, tcb] : connection_table) {
            if (!tcb.recv_buffer.empty()) {
                std::cout << "TCP got: ";
                std::cout.write(reinterpret_cast<const char*>(tcb.recv_buffer.data()), tcb.recv_buffer.size());
                std::cout << std::endl;
                tcb.recv_buffer.clear();
            }
        }
    }
    time_handle.print_summary();
    close(fd);
    return 0;

}