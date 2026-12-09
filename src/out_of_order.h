#pragma once
#include <cstddef>
#include <cstdint>
#include <map>
#include <utility>
#include <vector>

#include "retransmit.h" //for Segment

//receiver-side reordering for one connection.
//knows nothing about packets: just seq numbers and bytes.
//early segments wait in early_ until the gap before them is filled.
class Order {
    private:
        uint32_t RCV_NXT_ = 0;                //next byte we expect
        size_t window_;                       //max distance ahead of RCV_NXT_ we'll store
        std::map<uint32_t, Segment> early_;   //seq number -> segment that arrived early (kept sorted)
        std::vector<uint8_t> delivered_;      //in-order bytes ready for the app

        //function that stores segments that arrive early (emplace ignores a duplicate seq for free)
        void store(const Segment& segment) {
            early_.emplace(segment.seq_num, segment);
        }

        //append a segment's bytes to the in-order stream and move past them
        void deliver(const Segment& segment) {
            delivered_.insert(delivered_.end(), segment.contents.begin(), segment.contents.end());
            RCV_NXT_ += segment.contents.size(); //RCV_NXT counts bytes, not segments
        }

    public:
        //default arg so a Tcb can be default-constructed inside connection_table[key]
        Order(size_t window = 4096) : window_(window) {}

        //call once when the SYN arrives: client's ISN + 1
        void start(uint32_t rcv_nxt) {
            RCV_NXT_ = rcv_nxt;
            early_.clear();
            delivered_.clear();
        }

        //handles one arriving data segment, returns the number to put in our ACK
        //(ACKs are cumulative, so one number covers everything delivered)
        uint32_t arrival(const Segment& segment) {
            const uint32_t seq_num = segment.seq_num;

            //old / duplicate - we already have these bytes
            //TODO: a segment that starts old but ends new (overlap) should be trimmed, not dropped
            if (seq_num < RCV_NXT_) {
                return RCV_NXT_;
            }

            //too far ahead - outside our window, don't store it
            if (seq_num >= RCV_NXT_ + static_cast<uint32_t>(window_)) {
                return RCV_NXT_;
            }

            //early - park it until the gap before it fills
            if (seq_num != RCV_NXT_) {
                store(segment);
                return RCV_NXT_;
            }

            //in order - deliver it, then pull in any stored segments that now fit
            deliver(segment);

            //map is sorted, so begin() is always the lowest stored seq
            while (!early_.empty() && early_.begin()->first <= RCV_NXT_) {
                auto it = early_.begin();
                if (it->first == RCV_NXT_) {
                    deliver(it->second);   //fills the next gap (read its bytes BEFORE erasing)
                }
                //else: it starts before RCV_NXT_ (already covered) - just drop it
                early_.erase(it);
            }

            return RCV_NXT_;
        }

        //caller drains the in-order bytes: hands them over and leaves delivered_ empty
        std::vector<uint8_t> take_delivered() {
            return std::exchange(delivered_, {});
        }

        uint32_t rcv_nxt() const { return RCV_NXT_; }

        //TODO: seq wraparound - plain < breaks when seq numbers wrap past 2^32
};
