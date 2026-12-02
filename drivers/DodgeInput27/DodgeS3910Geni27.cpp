// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeS3910Geni27.h"
#include <PeripheralIO.h>

namespace dodge::input27 {
namespace {
struct Guard {
    Gate gate;
    explicit Guard(Gate g) : gate(g) { gate.enter(gate.context); }
    ~Guard() { gate.leave(gate.context); }
};

constexpr uint32_t active = GENI_STATUS_M_ACTIVE | (1u << 12);
constexpr unsigned pollLimit = 20000;

uint32_t read(const geni_spi &s, unsigned reg) { return s.se.rd(s.se.ctx, reg); }
void write(const geni_spi &s, unsigned reg, uint32_t value) { s.se.wr(s.se.ctx, reg, value); }

bool wait(const geni_spi &s, unsigned reg, uint32_t mask, bool set) {
    for (unsigned n = 0; n < pollLimit; ++n) {
        if (bool(read(s, reg) & mask) == set) return true;
        s.se.delay_us(s.se.ctx, 1);
    }
    return false;
}

bool channelsIdle(const geni_spi &s) {
    return !(read(s, SE_GENI_STATUS) & active) && !read(s, SE_GSI_EVENT_EN) &&
        !(read(s, SE_GENI_TX_FIFO_STATUS) & 0x0fffffffu) &&
        !(read(s, SE_GENI_RX_FIFO_STATUS) & GENI_RX_WC_MASK);
}

bool disjoint(uint64_t a, uint64_t b, size_t bytes) {
    return a && b && a <= UINT64_MAX - bytes && b <= UINT64_MAX - bytes &&
        (a + bytes <= b || b + bytes <= a);
}

bool dmaValid(const geni_spi::geni_dma &d) {
    return d.size >= S3910Geni::maxTransfer && d.clean && d.clean_inval && d.inval &&
        disjoint(d.tx_phys, d.rx_phys, d.size) &&
        disjoint(reinterpret_cast<uintptr_t>(d.tx_virt), reinterpret_cast<uintptr_t>(d.rx_virt), d.size);
}
} // namespace

int SharedQup1::vote(Resource resource, bool enabled) {
    if (resource == Resource::Wrapper)
        return ops_.wrapperVote(ops_.context, S3910Board::wrapper, enabled);
    return ops_.vddVote(ops_.context, S3910Board::vdd, S3910Board::vddUv, enabled);
}

int SharedQup1::acquire(Resource resource) {
    unsigned index = static_cast<unsigned>(resource);
    if (index >= 2 || !ops_.gate.enter || !ops_.gate.leave ||
        !ops_.wrapperVote || !ops_.vddVote) return -22;
    Guard guard(ops_.gate);
    auto &count = users_[index];
    if (count == UINT32_MAX) return -75;
    if (!count) {
        int rc = vote(resource, true);
        if (rc) return rc;
    }
    ++count;
    return 0;
}

int SharedQup1::release(Resource resource) {
    unsigned index = static_cast<unsigned>(resource);
    if (index >= 2 || !ops_.gate.enter || !ops_.gate.leave ||
        !ops_.wrapperVote || !ops_.vddVote) return -22;
    Guard guard(ops_.gate);
    auto &count = users_[index];
    if (!count) return -22;
    if (count == 1) {
        int rc = vote(resource, false);
        if (rc) return rc;
    }
    --count;
    return 0;
}

bool S3910Geni::valid() const {
    return ops_.gate.enter && ops_.gate.leave && ops_.claim && ops_.release &&
        ops_.serialClock && ops_.avdd && ops_.pins && ops_.reset && ops_.attention &&
        ops_.sleepMs && ops_.firmware && ops_.attachDma && ops_.detachDma;
}

int S3910Geni::pulseReset() {
    int rc = ops_.reset(ops_.context, S3910Board::reset, true);
    if (rc) return rc;
    sleep(10);
    rc = ops_.reset(ops_.context, S3910Board::reset, false);
    if (rc) return rc;
    sleep(80);
    ++generation_;
    return 0;
}

int S3910Geni::configure() {
    int rc = geni_spi_init(&spi_);
    if (!rc) rc = geni_spi_setup(&spi_, 0, 0);
    if (!rc) rc = geni_spi_set_clock(&spi_, S3910Board::spiHz, sourceHz_, select_);
    if (!rc) {
        const peripheral_io io{spi_.se.ctx, spi_.se.rd, spi_.se.wr, spi_.se.delay_us};
        uint32_t observed = 0;
        rc = sm8750_spi_timing(&io, 50, 0, &observed);
    }
    return rc;
}

int S3910Geni::acquire() {
    int rc = shared_.acquire(SharedQup1::Resource::Wrapper);
    if (rc) return rc;
    mark(Bus);
    rc = ops_.claim(ops_.context, S3910Board::se, S3910Board::wrapper, &spi_.se, &spi_.wrapper);
    if (rc) return rc;
    mark(Engine);
    if (!spi_.se.rd || !spi_.se.wr || !spi_.se.delay_us || !spi_.wrapper.rd) return -22;
    rc = ops_.serialClock(ops_.context, true, &sourceHz_, &select_);
    if (rc) return rc;
    mark(Clock);
    if (!sourceHz_ || !channelsIdle(spi_) ||
        (read(spi_, SE_GENI_DMA_MODE_EN) & GENI_DMA_MODE_EN) ||
        read(spi_, SE_DMA_TX_PTR_L) || read(spi_, SE_DMA_TX_PTR_H) ||
        read(spi_, SE_DMA_RX_PTR_L) || read(spi_, SE_DMA_RX_PTR_H)) return -16;

    rc = shared_.acquire(SharedQup1::Resource::TouchVdd);
    if (rc) return rc;
    mark(Vdd);
    rc = ops_.avdd(ops_.context, S3910Board::avddSid, S3910Board::avddPin, true);
    if (rc) return rc;
    mark(Avdd);
    sleep(200);
    rc = ops_.pins(ops_.context, S3910Board::reset, S3910Board::attention, true);
    if (rc) return rc;
    mark(Pins);

    rc = ops_.firmware(ops_.context, &spi_);
    if (!rc) rc = geni_spi_read_info(&spi_);
    if (rc) return rc;
    if (spi_.info.protocol != GENI_PROTO_SPI) return -71;
    if (spi_.info.fifo_disabled) {
        rc = ops_.attachDma(ops_.context, S3910Board::smmu, S3910Board::stream, maxTransfer, &spi_.dma);
        if (rc) return rc;
        mark(Dma);
        if (!dmaValid(spi_.dma)) return -22;
    }
    spi_.use_dma = has(Dma);
    spi_.poll_only = has(Dma) ? 2 : 1;
    spi_.poll_limit = pollLimit;
    mark(Configured);
    needsQuiesce_ = true;
    rc = configure();
    if (!rc) rc = pulseReset();
    return rc;
}

int S3910Geni::quiesce() {
    if (!needsQuiesce_) return 0;
    bool idle = !read(spi_, SE_GSI_EVENT_EN);
    if (!idle) return -16;
    if (read(spi_, SE_GENI_STATUS) & active) {
        write(spi_, SE_GENI_M_CMD_CTRL_REG, GENI_M_CMD_CANCEL);
        if (!wait(spi_, SE_GENI_STATUS, active, false)) {
            write(spi_, SE_GENI_M_CMD_CTRL_REG, GENI_M_CMD_ABORT);
            idle = wait(spi_, SE_GENI_STATUS, active, false);
        }
    }
    if (idle && has(Dma)) {
        write(spi_, SE_DMA_TX_IRQ_CLR, GENI_DMA_RESET_DONE);
        write(spi_, SE_DMA_RX_IRQ_CLR, GENI_DMA_RESET_DONE);
        write(spi_, SE_DMA_TX_IRQ_EN_SET, GENI_DMA_RESET_DONE);
        write(spi_, SE_DMA_RX_IRQ_EN_SET, GENI_DMA_RESET_DONE);
        write(spi_, SE_DMA_TX_FSM_RST, 1);
        write(spi_, SE_DMA_RX_FSM_RST, 1);
        bool tx = wait(spi_, SE_DMA_TX_IRQ_STAT, GENI_DMA_RESET_DONE, true);
        bool rx = wait(spi_, SE_DMA_RX_IRQ_STAT, GENI_DMA_RESET_DONE, true);
        idle = tx && rx;
    }
    if (!idle || !channelsIdle(spi_)) {
        if (!ops_.hardReset) return -110;
        int rc = ops_.hardReset(ops_.context, S3910Board::se);
        if (rc) return rc;
        if (!channelsIdle(spi_)) return -110;
    }
    write(spi_, SE_IRQ_EN, 0);
    write(spi_, SE_GENI_M_IRQ_CLEAR, UINT32_MAX);
    write(spi_, SE_DMA_TX_IRQ_CLR, UINT32_MAX);
    write(spi_, SE_DMA_RX_IRQ_CLR, UINT32_MAX);
    write(spi_, SE_GENI_DMA_MODE_EN, read(spi_, SE_GENI_DMA_MODE_EN) & ~GENI_DMA_MODE_EN);
    if (has(Dma)) {
        const unsigned pointers[] = {SE_DMA_TX_PTR_L, SE_DMA_TX_PTR_H, SE_DMA_RX_PTR_L, SE_DMA_RX_PTR_H};
        for (unsigned reg : pointers) write(spi_, reg, 0);
    }
    if ((read(spi_, SE_GENI_DMA_MODE_EN) & GENI_DMA_MODE_EN) || !channelsIdle(spi_)) return -110;
    needsQuiesce_ = false;
    return 0;
}

int S3910Geni::unwind() {
    ready_ = false;
    int rc = quiesce();
    if (rc) return rc;
    clear(Configured);
    if (has(Dma)) {
        rc = ops_.detachDma(ops_.context, S3910Board::smmu, S3910Board::stream);
        if (rc) return rc;
        clear(Dma);
    }
    if (has(Pins)) {
        rc = ops_.reset(ops_.context, S3910Board::reset, true);
        if (rc) return rc;
    }
    if (has(Avdd)) {
        rc = ops_.avdd(ops_.context, S3910Board::avddSid, S3910Board::avddPin, false);
        if (rc) return rc;
        clear(Avdd);
    }
    if (has(Vdd)) {
        rc = shared_.release(SharedQup1::Resource::TouchVdd);
        if (rc) return rc;
        clear(Vdd);
    }
    if (has(Pins)) {
        rc = ops_.pins(ops_.context, S3910Board::reset, S3910Board::attention, false);
        if (rc) return rc;
        clear(Pins);
    }
    if (has(Clock)) {
        rc = ops_.serialClock(ops_.context, false, nullptr, nullptr);
        if (rc) return rc;
        clear(Clock);
    }
    if (has(Engine)) {
        rc = ops_.release(ops_.context);
        if (rc) return rc;
        clear(Engine);
    }
    if (has(Bus)) {
        rc = shared_.release(SharedQup1::Resource::Wrapper);
        if (rc) return rc;
        clear(Bus);
    }
    spi_ = {};
    return 0;
}

int S3910Geni::start() {
    if (!valid()) return -22;
    Guard guard(ops_.gate);
    if (ready_) return 0;
    int rc = unwind();
    if (rc) return rc;
    rc = acquire();
    if (rc) {
        int cleanup = unwind();
        return cleanup ? cleanup : rc;
    }
    ready_ = true;
    return 0;
}

int S3910Geni::stop() {
    if (!valid()) return -22;
    Guard guard(ops_.gate);
    return unwind();
}

int S3910Geni::recoverLocked() {
    if (!has(Configured)) return -19;
    ready_ = false;
    int rc = quiesce();
    if (rc) return rc;
    rc = ops_.reset(ops_.context, S3910Board::reset, true);
    if (rc) return rc;
    if (has(Avdd)) {
        rc = ops_.avdd(ops_.context, S3910Board::avddSid, S3910Board::avddPin, false);
        if (rc) return rc;
        clear(Avdd);
    }
    if (has(Vdd)) {
        rc = shared_.release(SharedQup1::Resource::TouchVdd);
        if (rc) return rc;
        clear(Vdd);
    }
    sleep(10);
    rc = shared_.acquire(SharedQup1::Resource::TouchVdd);
    if (rc) return rc;
    mark(Vdd);
    rc = ops_.avdd(ops_.context, S3910Board::avddSid, S3910Board::avddPin, true);
    if (rc) return rc;
    mark(Avdd);
    sleep(200);
    rc = ops_.firmware(ops_.context, &spi_);
    if (rc) return rc;
    needsQuiesce_ = true;
    rc = configure();
    if (!rc) rc = pulseReset();
    ready_ = !rc;
    return rc;
}

int S3910Geni::recover() {
    if (!valid()) return -22;
    Guard guard(ops_.gate);
    return recoverLocked();
}

int S3910Geni::transfer(const uint8_t *tx, uint8_t *rx, size_t bytes) {
    if (!valid() || (!tx && !rx) || !bytes || bytes > maxTransfer) return -22;
    Guard guard(ops_.gate);
    if (!ready_) return -19;
    uint8_t dummy[maxTransfer], received[maxTransfer];
    if (!tx) {
        for (size_t i = 0; i < bytes; ++i) dummy[i] = 0xff;
        tx = dummy;
    }
    if (read(spi_, GENI_FW_REVISION_RO) != spi_.info.fw_revision || read(spi_, SE_GSI_EVENT_EN)) return -16;
    int rc = channelsIdle(spi_) ? geni_spi_transfer(&spi_, tx, rx ? received : nullptr, bytes, 0) : -16;
    if (!rc && (!channelsIdle(spi_) ||
        (has(Dma) && (spi_.last_tx_in != bytes || (rx && spi_.last_rx_in != bytes))))) rc = -5;
    if (rc) {
        int recovery = recoverLocked();
        return recovery ? recovery : rc;
    }
    for (size_t i = 0; rx && i < bytes; ++i) rx[i] = received[i];
    return 0;
}

int S3910Geni::attention(bool &asserted) {
    if (!valid()) return -22;
    Guard guard(ops_.gate);
    return ready_ ? ops_.attention(ops_.context, S3910Board::attention, &asserted) : -19;
}

uint64_t S3910Geni::generation() {
    if (!valid()) return 0;
    Guard guard(ops_.gate);
    return generation_;
}

} // namespace dodge::input27
