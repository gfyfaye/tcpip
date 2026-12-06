#pragma once
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "checksum.h"
#include "debug.h"
#include "retransmit.h"

//for each socket connection
enum class TCPState {
    LISTEN,
    SYN_RECEIVED,
    ESTABLISHED,
    CLOSE_WAIT,
    CLOSED
};

#pragma pack(push, 1)
struct TcpHeader {
    uint16_t src_port;
    uint16_t dest_port;
    uint32_t seq_num;
    uint32_t ack_num;

    uint8_t data_offset_reserved;
    uint8_t flags; //FIN, SYN, RST, PSH, ACK, URG

    uint16_t window_size;
    uint16_t checksum;
    uint16_t urget_pointer;
};

struct ConnectionKey {
    uint32_t src_ip;
    uint32_t dest_ip;
    uint16_t src_port;
    uint16_t dest_port;

    bool operator==(const ConnectionKey& other) const {
        return src_ip == other.src_ip &&
               dest_ip == other.dest_ip &&
               src_port == other.src_port &&
               dest_port == other.dest_port;
    }
};

struct TcpPseudoHeader {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint8_t zero;
    uint8_t protocol; //6 for tcp
    uint16_t tcp_length; //tcp header + payload len
};
#pragma pack(pop)

struct Tcb {
    TCPState state;
    uint32_t SND_NXT; //seq # - next seq # to send
    uint32_t SND_UNA; //seq # - smallest seq # sent prev
    uint32_t RCV_NXT; //seq # - next expected to receive
    uint16_t RCV_WND; //buffer space available - flow control
    std::vector<uint8_t> recv_buffer;
    Retransmitter retransmitter;
    uint8_t peer_mac[6] = {}; //client's MAC, saved at SYN so we can send without an incoming packet
};

namespace std {
    template <>
    struct hash<ConnectionKey> {
        size_t operator() (const ConnectionKey& key) const {
            //hash individually, XOR into one result 
            size_t h1 = std::hash<uint32_t>{}(key.src_ip);
            size_t h2 = std::hash<uint32_t>{}(key.dest_ip);
            size_t h3 = std::hash<uint32_t>{}(key.src_port);
            size_t h4 = std::hash<uint32_t>{}(key.dest_port);

            return h1 ^ (h2 << 1) ^ (h3 << 2) ^ (h4 << 3);
        }
    };
}

constexpr size_t WINDOW_CAPACITY = 4096;
using ConnectionTable = std::unordered_map<ConnectionKey, Tcb>;

//builds a full eth + ip + tcp frame in its own buffer and sends it
//IPs are network order (as stored in ConnectionKey); ports, seq, ack, window are host order
void send_segment(int fd, const uint8_t* src_mac, const uint8_t* dst_mac,
                  uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                  uint32_t seq, uint32_t ack, uint8_t flags, uint16_t window,
                  const uint8_t* payload, size_t len) {
    constexpr size_t HEADERS_SIZE = sizeof(EthernetHeader) + sizeof(Ipv4Header) + sizeof(TcpHeader);
    uint8_t frame[1514] = {}; //{} zeroes the buffer
    if (HEADERS_SIZE + len > sizeof(frame)) {
        LOG("segment too big for one frame");
        return;
    }

    auto* eth = reinterpret_cast<EthernetHeader*>(frame);
    auto* ip  = reinterpret_cast<Ipv4Header*>(frame + sizeof(EthernetHeader));
    auto* tcp = reinterpret_cast<TcpHeader*>(frame + sizeof(EthernetHeader) + sizeof(Ipv4Header));
    uint8_t* tcp_payload = frame + HEADERS_SIZE;

    //ethernet
    std::memcpy(eth->src_mac, src_mac, 6);
    std::memcpy(eth->dst_mac, dst_mac, 6);
    eth->ethertype = htons(0x0800);

    //ip - fields that used to come "for free" from the incoming packet are set by hand now
    ip->version_ihl = 0x45; //IPv4, 5 * 4 = 20 byte header
    ip->ttl = 64;
    ip->protocol = 6;
    ip->total_length = htons(sizeof(Ipv4Header) + sizeof(TcpHeader) + len);
    ip->sourceIP = src_ip;
    ip->destIP = dst_ip;
    ip->checksum = htons(fold_and_generate(sum_words(reinterpret_cast<uint8_t*>(ip), sizeof(Ipv4Header), 0)));

    //tcp
    tcp->src_port = htons(src_port);
    tcp->dest_port = htons(dst_port);
    tcp->seq_num = htonl(seq);
    tcp->ack_num = htonl(ack);
    tcp->data_offset_reserved = 5 << 4;
    tcp->flags = flags;
    tcp->window_size = htons(window);
    if (len > 0) std::memcpy(tcp_payload, payload, len);

    TcpPseudoHeader pseudo_header {src_ip, dst_ip, 0, 6, htons(static_cast<uint16_t>(sizeof(TcpHeader) + len))};
    uint32_t pseudo_sum = sum_words(reinterpret_cast<const uint8_t*>(&pseudo_header), sizeof(TcpPseudoHeader), 0);
    uint32_t all_sum = sum_words(reinterpret_cast<const uint8_t*>(tcp), sizeof(TcpHeader) + len, pseudo_sum);
    tcp->checksum = htons(fold_and_generate(all_sum));

    write(fd, frame, HEADERS_SIZE + len);
}

//reply to an incoming packet: our src = their dest, and vice versa
void send_tcp_reply(int fd, EthernetHeader* eth, TcpHeader* tcp, Tcb& tcb, uint8_t* local_mac,
                     uint32_t src_ip, uint32_t dest_ip, uint8_t reply_flags,
                     const uint8_t* payload_ptr, ssize_t payload_length) {
    uint32_t seq = (reply_flags & 0x02) ? tcb.SND_UNA : tcb.SND_NXT;
    send_segment(fd, local_mac, eth->src_mac, dest_ip, src_ip,
                 ntohs(tcp->dest_port), ntohs(tcp->src_port),
                 seq, tcb.RCV_NXT, reply_flags, tcb.RCV_WND, payload_ptr, payload_length);
}

//resend an unACKed segment; no incoming packet, so everything comes from key + tcb + seg
void send_retransmit(int fd, const uint8_t* local_mac, const ConnectionKey& key, const Tcb& tcb, const Segment& seg) {
    LOG("retransmitting seq " << seg.seq_num);
    send_segment(fd, local_mac, tcb.peer_mac, key.dest_ip, key.src_ip,
                 key.dest_port, key.src_port,
                 seg.seq_num, tcb.RCV_NXT, 0x18, tcb.RCV_WND, //PSH+ACK
                 seg.contents.data(), seg.contents.size());
}


void handle_tcp (int fd, uint8_t* packet, ssize_t n, uint32_t src_ip, uint32_t dest_ip, uint8_t* local_mac, EthernetHeader* eth, Ipv4Header* ip, ConnectionTable& connection_table, PacketTimes& times) {
    if (static_cast<ssize_t>(sizeof(TcpHeader)) > n) {
        LOG("Packet too short to contain a TCP Packet");
        return;
    }
    LOG("reached handle TCP");

    TcpHeader* tcp = reinterpret_cast<TcpHeader*>(packet);

    uint16_t src_port = ntohs(tcp->src_port);
    uint16_t dest_port = ntohs(tcp->dest_port);

    bool FIN = tcp->flags & 0x01;
    bool SYN = tcp->flags & 0x02;
    bool RST = tcp->flags & 0x04;
    bool PSH = tcp->flags & 0x08;
    bool ACK = tcp->flags & 0x10;
    bool URG = tcp->flags & 0x20;

    size_t tcp_header_len = (tcp->data_offset_reserved >> 4) * 4;
    const uint8_t* payload_ptr = packet + tcp_header_len;
    const ssize_t payload_length = n - tcp_header_len;

    uint32_t seq_num = ntohl(tcp->seq_num); //incoming seq #
    uint32_t ack_num = ntohl(tcp->ack_num); //incoming ack #

    ConnectionKey key {src_ip, dest_ip, src_port, dest_port};

    //unknown connection, reply RST
    if (connection_table.find(key) == connection_table.end() && !SYN) {
        if (RST) return; //never answer an RST with an RST

        Tcb rst_tcb{};
        uint8_t rst_flags;
        if (ACK) {
            rst_tcb.SND_UNA = rst_tcb.SND_NXT = ack_num;
            rst_flags = 0x04; //RST
        } else {
            rst_tcb.SND_UNA = rst_tcb.SND_NXT = 0;
            rst_tcb.RCV_NXT = seq_num + payload_length + (FIN ? 1 : 0);
            rst_flags = 0x14; //RST + ACK
        }
        send_tcp_reply(fd, eth, tcp, rst_tcb, local_mac, src_ip, dest_ip, rst_flags, nullptr, 0);
        return;
    }

    Tcb& tcb = connection_table[key];

    //any ACK may confirm data we sent: drop it from the retransmit queue
    if (ACK) {
        tcb.retransmitter.on_ack(ack_num, now_ns());
    }

    bool should_reply = false;
    uint8_t reply_flags = 0;

    times.l4_time = now_ns() - times.start;

    //new connection, not acknowledged yet
    if (SYN && !ACK) {
        tcb.state = TCPState::SYN_RECEIVED;
        tcb.RCV_NXT = seq_num + 1;
        //use 0 as personal isn, next to send is 1
        tcb.SND_NXT = 1;
        tcb.SND_UNA = 0; //we expect 0 back
        tcb.RCV_WND = WINDOW_CAPACITY;
        std::memcpy(tcb.peer_mac, eth->src_mac, 6); //remember who to send to for retransmits
        should_reply = true;
        reply_flags = 0x12;

    }

    //abort
    else if (RST) {
        tcb.state = TCPState::CLOSED;
        connection_table.erase(key);
    }
    //close connection
    else if (FIN) {
        tcb.RCV_NXT += 1;
        tcb.state = TCPState::CLOSE_WAIT;
        should_reply = true;
        reply_flags = 0x10;
    }
    else if (ACK && payload_length > 0 && tcb.state == TCPState::ESTABLISHED) {
        if (seq_num == tcb.RCV_NXT) {
            tcb.recv_buffer.insert(tcb.recv_buffer.end(), payload_ptr, payload_ptr + payload_length);
            tcb.RCV_NXT += payload_length;

            //echo: send_segment copies the payload into its own frame, so no memmove needed
            send_tcp_reply(fd, eth, tcp, tcb, local_mac, src_ip, dest_ip, 0x18, payload_ptr, payload_length); //PSH+ACK
            //keep a copy until the client ACKs it
            tcb.retransmitter.add(tcb.SND_NXT, now_ns(), payload_ptr, payload_length);
            tcb.SND_NXT += payload_length;
            return;
        }     
    
        should_reply = true;
        reply_flags = 0x10; //ACK
    }

    //last part of handshake
    else if (ACK && !SYN) {
        if (ack_num != tcb.SND_NXT) { //check the ACK matches SYN # we expect to receive next
            LOG("unexpected ACK");
            return;
        }
        tcb.state = TCPState::ESTABLISHED;
        tcb.SND_UNA = ack_num;
    }

    if (should_reply) {
        //plain ACK - no payload
        send_tcp_reply(fd, eth, tcp, tcb, local_mac, src_ip, dest_ip, reply_flags, nullptr, 0);
    }
}