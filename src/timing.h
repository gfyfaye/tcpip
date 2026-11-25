#pragma once
#include <chrono>
#include <cstdint>
#include <vector>
#include <algorithm>
#include <iostream>
#include <unordered_map>
#include <sys/types.h> 

struct PacketTimes {
    ssize_t size;
    uint64_t start;
    uint64_t eth_time;
    uint64_t ip_time;
    uint64_t l4_time;
};

inline uint64_t now_ns() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

class TimeHandle {
    private:
        std::vector<PacketTimes> all_times;

    public:
        TimeHandle() {
            all_times.reserve(10000);
        }
        
        void record(PacketTimes times) {
            all_times.push_back(times); 
        }

        uint64_t median(std::vector<uint64_t>& v) {
            if (v.empty()) {return 0;}

            auto mid = v.begin() + v.size() / 2;
            std::nth_element(v.begin(), mid, v.end());
            return *mid;
        }

        void print_summary() {
            //iterate all times, push them onto hash map by size
            //for each size, calculate the median of each type of time in the struct
            //output results, call this in the bottom of main
            std::unordered_map<ssize_t, std::vector<PacketTimes>> time_mp;

            for (const PacketTimes& times: all_times) {
                time_mp[times.size].push_back(times);
            }

            //iterate over sizes
            for (auto& [size, packets] : time_mp) {
                std::vector<uint64_t> eth_times;
                std::vector<uint64_t> ip_times;
                std::vector<uint64_t> l4_times;
                // packets = every PacketTimes with this size
                for (const auto& packet: packets) {
                    eth_times.push_back(packet.eth_time);
                    if (packet.ip_time) ip_times.push_back(packet.ip_time - packet.eth_time);
                    if (packet.l4_time) l4_times.push_back(packet.l4_time - packet.ip_time);
                }

                std::cout << "size " << size << " (" << packets.size() << " packets)"
                      << " | eth: " << median(eth_times)
                      << " | ip: "  << median(ip_times)
                      << " | l4: "  << median(l4_times) << " ns" << std::endl;
            }
        }
};