// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "DodgeBtBoard27.h"

namespace dodge::bt {

struct Bytes {
    const uint8_t *data;
    size_t size;
};

struct Firmware {
    Bytes rampatch, nvm;
    uint32_t soc; // Expected SoC from the platform's firmware selection.
    uint8_t address[6]; // Bluetooth controller byte order, least significant byte first.
};

enum class H4 : uint8_t { Command = 1, Acl, Sco, Event, Iso };
inline constexpr size_t maxH4Frame = 5 + 0x3fff;
struct Packet {
    size_t size = 0;
    uint8_t data[maxH4Frame]{};
    bool leEvent() const { return size >= 4 && data[0] == 4 && data[1] == 0x3e; }
};

class Hci {
public:
    explicit Hci(Board &board) : board_(board) {}
    Hci(const Hci &) = delete;
    Hci &operator=(const Hci &) = delete;
    Status start(const Firmware &firmware, Rate rate);
    Status stop();
    Status recover(const Firmware &firmware, Rate rate);
    bool ready() const { return ready_; }
    uint32_t generation() const { return generation_; }
    Status submit(Bytes frame);
    Status receive(Packet &packet);
    // The caller retains bytes beyond consumed when the RX queue is full.
    Status ingest(Bytes bytes, size_t &consumed);
    // Run on queued work, on WAKE_ACK and on the 100 ms wake retry timer.
    Status pump();
    Status sleep();
    Status uartError();

private:
    struct Queue {
        static constexpr unsigned depth = 4;
        Packet frames[depth]{};
        unsigned head = 0, count = 0;
        bool full() const { return count == depth; }
        Packet &front() { return frames[head]; }
        void push(Bytes frame);
        void pop();
        void clear() { head = count = 0; }
    };
    enum class Wake { Asleep, Waking, Awake };
    enum class Reply { Required, Baud, Patch };
    Status fail(Status status);
    Status control(uint8_t byte);
    Status complete(uint16_t opcode, int subcommand, size_t length,
                    Reply policy = Reply::Required);
    Status bootstrapWake();
    Status download(Bytes image, bool nvm, const Firmware &, uint8_t baud,
                    const size_t (&tags)[3]);
    Status write(Bytes frame);
    Status parseByte(uint8_t byte);

    Board &board_;
    Queue rx_, tx_;
    Packet scratch_;
    size_t target_ = 0;
    bool ready_ = false, faulted_ = false, peerAsleep_ = false;
    Wake wake_ = Wake::Awake;
    uint64_t wakeAt_ = 0;
    unsigned wakeAttempts_ = 0;
    uint32_t generation_ = 0;
};

} // namespace dodge::bt
