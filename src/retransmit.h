#pragma once
#include <cstdint>
#include <deque>
#include <vector>

struct RetransmitTimer {
    int retransmit_count = 0;
    uint64_t deadline = 0;
    uint64_t RTO = 200'000'000; //200 ms (in ns)
};

struct Segment {
    uint32_t seq_num;
    std::vector<uint8_t> contents;
};

class Retransmitter {
    private:
        RetransmitTimer timer;
        std::deque<Segment> retransmit_q;


    public:
        Retransmitter() {};
        
        void add(uint32_t seq, uint64_t now, const uint8_t* data, size_t len) {
            //create and add a new segment onto the queue
            Segment new_seg = {seq, std::vector<uint8_t>(data, data+len)};
            retransmit_q.push_back(new_seg);
            
            //make timer run if it wasn't before
            if (timer.deadline == 0) {
                timer.deadline = now+timer.RTO;
            }
        }

        void on_ack(uint32_t ack_num, uint64_t now) {
            bool removed_any = false;
            
            //check if this ACK resolves segments from the front of the queue
            while (!retransmit_q.empty()) {
                Segment& front_segment = retransmit_q.front();
                //last byte of segment's data = seq $ + content size, ack will be byte after this
                uint32_t seg_end = front_segment.seq_num + front_segment.contents.size();

                if (ack_num >= seg_end) {
                    retransmit_q.pop_front();
                    removed_any = true;
                }
                else {
                    break;
                }
            }
            
            if (removed_any) {
                timer.RTO = 200'000'000;
                timer.retransmit_count = 0;
                if (retransmit_q.empty()) { timer.deadline = 0; } //stop timer if no sent packets
                else { timer.deadline = now + timer.RTO; } //new deadline if we still hv un-acked packets in wait
            }
        }
        
        const Segment* on_timeout(uint64_t now) {
            if (retransmit_q.empty()) {
                return nullptr;
                
            }

            timer.RTO *= 2;
            timer.retransmit_count++;
            timer.deadline = now + timer.RTO;
            return &retransmit_q.front();
        }

        const uint64_t get_deadline() {
            return timer.deadline;
        }

        const bool is_retransmit_queue_empty() {
            return retransmit_q.empty();
        }
};