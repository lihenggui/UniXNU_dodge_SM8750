// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

extern "C" {
#include <GeniSpi.h>
}

namespace dodge::input27 {

struct S3910Board {
    static constexpr uintptr_t se = 0xa90000, wrapper = 0xac0000, smmu = 0x15000000;
    static constexpr unsigned stream = 0xa3, spiHz = 19000000;
    static constexpr unsigned reset = 161, attention = 162;
    static constexpr unsigned vddUv = 1800000, avddSid = 9, avddPin = 3;
    static constexpr char vdd[] = "pm_humu_l4";
};

struct Gate {
    void *context;
    void (*enter)(void *);
    void (*leave)(void *);
    bool (*heldByCurrentThread)(void *) = nullptr;
};

// A board-wide instance can also serve QUP1 SE5 and other clients. A disable
// relinquishes this owner's vote and preserves any independent firmware vote.
struct SharedOps {
    Gate gate;
    void *context;
    int (*wrapperVote)(void *, uintptr_t, bool);
    int (*vddVote)(void *, const char *, unsigned, bool);
};

class SharedQup1 {
public:
    enum class Resource { Wrapper, TouchVdd };
    explicit SharedQup1(SharedOps ops) : ops_(ops) {}
    SharedQup1(const SharedQup1 &) = delete;
    SharedQup1 &operator=(const SharedQup1 &) = delete;
    int acquire(Resource);
    int release(Resource);
private:
    SharedOps ops_;
    unsigned users_[2]{};
    int vote(Resource, bool);
};

struct S3910GeniOps {
    Gate gate;
    void *context;
    // Claim snapshots board-owned SE state and provides its register windows.
    // A failing acquisition leaves no lease. Disable/release failures keep
    // their lease and must permit retry. These callbacks run on a sleepable gate.
    int (*claim)(void *, uintptr_t se, uintptr_t wrapper, geni_io *, geni_io *);
    int (*release)(void *);
    int (*serialClock)(void *, bool enabled, unsigned *sourceHz, unsigned *select);
    int (*avdd)(void *, unsigned sid, unsigned pin, bool enabled);
    int (*pins)(void *, unsigned reset, unsigned attention, bool enabled);
    int (*reset)(void *, unsigned pin, bool asserted);
    int (*attention)(void *, unsigned pin, bool *asserted);
    void (*sleepMs)(void *, unsigned);
    // Prepare/adopt the reviewed SPI firmware on an idle engine.
    int (*firmware)(void *, geni_spi *);
    // The stream owner allocates isolated bounce buffers and synchronizes the
    // mapping before returning. Detach synchronizes invalidation before free.
    int (*attachDma)(void *, uintptr_t, unsigned, size_t minimumBytes, geni_spi::geni_dma *);
    int (*detachDma)(void *, uintptr_t, unsigned);
    // Optional exclusive SE reset. Success proves that it cannot issue DMA.
    int (*hardReset)(void *, uintptr_t);
};

class S3910Geni {
public:
    static constexpr size_t maxTransfer = 519;
    S3910Geni(SharedQup1 &shared, S3910GeniOps ops) : shared_(shared), ops_(ops) {}
    S3910Geni(const S3910Geni &) = delete;
    S3910Geni &operator=(const S3910Geni &) = delete;
    int start();
    // Keep the platform owner alive until stop succeeds. A failed fence or
    // release keeps the affected lease for a subsequent stop call.
    int stop();
    int recover();
    int transfer(const uint8_t *tx, uint8_t *rx, size_t);
    int attention(bool &asserted);
    void sleep(unsigned ms) { ops_.sleepMs(ops_.context, ms); }
    // The protocol session must be renegotiated after a generation change.
    uint64_t generation();
private:
    enum Stage { Bus, Engine, Clock, Vdd, Avdd, Pins, Dma, Configured };
    SharedQup1 &shared_;
    S3910GeniOps ops_;
    geni_spi spi_{};
    unsigned stages_ = 0, sourceHz_ = 0, select_ = 0;
    uint64_t generation_ = 0;
    bool ready_ = false, needsQuiesce_ = false;
    bool has(Stage s) const { return stages_ & (1u << s); }
    void mark(Stage s) { stages_ |= 1u << s; }
    void clear(Stage s) { stages_ &= ~(1u << s); }
    bool valid() const;
    int acquire();
    int unwind();
    int configure();
    int pulseReset();
    int quiesce();
    int recoverLocked();
};

} // namespace dodge::input27
