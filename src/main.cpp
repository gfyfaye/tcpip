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
#include <poll.h>

#include "ethernet.h"
#include "arp.h"
#include "ipv4.h"
#include "timing.h"
#include "stack.h"
#include "retransmit.h"

constexpr size_t BUFFER_SIZE = 2048;

void on_sigint(int) {} //does nothing, allows ctrl C to interupt read

void handle_frame(StackContext& ctx, uint8_t* buf, ssize_t n, PacketTimes& times) {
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
        handle_arp(ctx.fd, buf, eth, n, ctx.local_ip, ctx.local_mac, ctx.arp_table);
    }
    else if (ethertype == 0x0800) {
        handle_ipv4(ctx.fd, buf + sizeof(EthernetHeader), n - static_cast<ssize_t>(sizeof(EthernetHeader)),
                    ctx.local_mac, eth, ctx.socket_manager, ctx.connection_table, times);
    }
}

int main() {

    TimeHandle time_handle;

    StackContext ctx;

    struct sigaction sa{};
    sa.sa_handler = on_sigint;
    sigaction(SIGINT, &sa, nullptr);

    //for arp
    ctx.arp_table.reserve(64);

    //for udp
    ctx.socket_manager.reserve(64);
    //register a port
    ctx.socket_manager[9000] = std::make_unique<UdpQueue>();
    
    //for tcp
    ctx.connection_table.reserve(64);
    
    ctx.fd = open("/dev/net/tun", O_RDWR);

    if (ctx.fd == -1) {
        perror("Error opening file\n");
        return 1;
    }

    //request TAP device named tap0
    struct ifreq ifr;
    std::memset(&ifr, 0, sizeof(ifr));

    //provide l2 Ethernet frames not l3 IP packets + don't prepend the 4-byte 'packet info' struct
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI; 

    std::memcpy(ifr.ifr_name, "tap0", 5);

    if (ioctl(ctx.fd, TUNSETIFF, reinterpret_cast<void*>(&ifr)) < 0) {
        perror("Failed to configure TAP interface via ioctl.\n");
        close(ctx.fd);
        return 1;
    }
    //claim an IP address
    ctx.local_ip = inet_addr("10.0.0.5");

    //read stream
    uint8_t buffer[BUFFER_SIZE];

    struct pollfd pfd;
    pfd.fd = ctx.fd;
    pfd.events = POLLIN;

    while (true) {
        //to store times for this packet
        PacketTimes times{};
        
        //for packet retransmission
        uint64_t earliest = UINT64_MAX; //the earliest deadline out of sent packets

        //iterate connections - retransmitters to find the earliest retransmission deadline out of set packets 
        for (auto& [key, tcb] : ctx.connection_table) {
            auto& retransmitter = tcb.retransmitter;
            if (!retransmitter.is_retransmit_queue_empty()) {
                earliest = std::min(retransmitter.get_deadline(), earliest);
            }
        }

        int timeout_ms = -1;
        if (earliest != UINT64_MAX) {
            uint64_t now = now_ns();
            timeout_ms = (earliest <= now) ? 0 : (earliest - now) / 1'000'000;
        }
        int ret = poll(&pfd, 1, timeout_ms);

        if (ret < 0) break; //ctrl+c action

        if (ret > 0) {
            std::memset(buffer, 0, BUFFER_SIZE);
            
            ssize_t bytes_read = read(ctx.fd, buffer, BUFFER_SIZE);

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
            handle_frame(ctx, buffer, bytes_read, times);

            time_handle.record(times);

            for (auto& [key, tcb] : ctx.connection_table) {
                if (!tcb.recv_buffer.empty()) {
                    std::cout << "TCP got: ";
                    std::cout.write(reinterpret_cast<const char*>(tcb.recv_buffer.data()), tcb.recv_buffer.size());
                    std::cout << std::endl;
                    tcb.recv_buffer.clear();
                }
            }

            //for udp
            auto& q = ctx.socket_manager[9000];
            while (auto payload = q->pop()) {
                std::cout << "port 9000 got: ";
                std::cout.write(reinterpret_cast<const char*>(payload->data()), payload->size());
                std::cout << std::endl;
            }
        }

        for (auto& [key, tcb] : ctx.connection_table) {
            uint64_t now = now_ns();
            Retransmitter& retransmit = tcb.retransmitter;
            if (!retransmit.is_retransmit_queue_empty() && now >= retransmit.get_deadline()) {
                const Segment* seg = retransmit.on_timeout(now); //the one that expired
                if (seg) send_retransmit(ctx.fd, ctx.local_mac, key, tcb, *seg);
            }
        }

    }
    time_handle.print_summary();
    close(ctx.fd);
    return 0;

}