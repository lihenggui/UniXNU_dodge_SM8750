// SPDX-License-Identifier: MIT
#include "DodgeA830Board27.h"
#include "NativeAdrenoSha256.h"

namespace DodgeGpu27 {
namespace {
#include "DodgeA830BoardData27.inc"

void encodeId(uint32_t id, uint8_t (&out)[4])
{
    for (unsigned i = 0; i < 4; ++i) out[i] = static_cast<uint8_t>(id >> (8 * i));
}
}

const BoardFacts &boardFacts() { return Facts; }
const Bin *bins() { return Bins; }
const GmuOpp *gmuOpps() { return GmuLevels; }
const uint32_t *ddrVotes() { return DdrVotes; }
const uint32_t *cnocVotes() { return CnocVotes; }
const FirmwarePin *firmwarePins() { return Pins; }

OppTable selectOpps(int speedFuse, int sku)
{
    for (unsigned i = 0; i < BinCount; ++i) {
        const Bin &bin = Bins[i];
        if (bin.speedFuse >= 0 && bin.speedFuse == speedFuse)
            return {bin.levels, bin.count, bin.initial, static_cast<int>(i)};
    }
    for (unsigned i = 0; i < BinCount; ++i) {
        const Bin &bin = Bins[i];
        if (sku >= 0 && sku < 32 && (bin.skuMask & (1u << sku)))
            return {bin.levels, bin.count, bin.initial, static_cast<int>(i)};
    }
    // Unknown fuse and SKU. Cap the clock at the common table and retain
    // the highest captured bus votes for those clocks.
    return {Bins[0].levels, CommonLevels, Bins[0].initial, -1};
}

bool verifyFirmware(unsigned image, const Firmware &firmware)
{
    if (image >= FirmwareCount || !firmware.data || firmware.length != Pins[image].length) return false;
    uint8_t digest[32];
    NativeAdrenoSha256::hash(firmware.data, firmware.length, digest);
    unsigned difference = 0;
    for (unsigned i = 0; i < sizeof digest; ++i) difference |= digest[i] ^ Pins[image].sha256[i];
    return difference == 0;
}

Result DodgeA830Board27::start(const BoardOps &ops, const Firmware *firmware)
{
    if (ready_) return Result::Busy;
    if (!ops.probe) return Result::Invalid;
    uint32_t soc = 0, chip = 0;
    int fuse = -1, sku = -1;
    const auto probed = ops.probe(ops.cookie, &soc, &chip, &fuse, &sku);
    if (probed != Result::Ok) return probed;
    if ((soc != 618 && soc != 639) || chip != Facts.chipId) return Result::Unsupported;
    if (!firmware || !ops.start || !ops.vote || !ops.stop || !ops.publishIds) return Result::Invalid;
    for (unsigned i = 0; i < FirmwareCount; ++i)
        if (!verifyFirmware(i, firmware[i])) return Result::Denied;
    const auto table = selectOpps(fuse, sku);
    auto result = ops.start(ops.cookie, Facts, firmware, table);
    if (result == Result::Ok) result = ops.vote(ops.cookie, table.initial + 1, table.levels[table.initial], MaxPolls);
    if (result == Result::Ok) {
        uint8_t vendor[4], device[4];
        encodeId(Facts.vendorId, vendor);
        encodeId(chip, device);
        if (!ops.publishIds(ops.cookie, vendor, device)) result = Result::Fault;
    }
    if (result != Result::Ok) {
        ops.stop(ops.cookie);
        return result;
    }
    ops_ = ops;
    opps_ = table;
    level_ = table.initial;
    ready_ = true;
    return Result::Ok;
}

void DodgeA830Board27::stop()
{
    if (!ready_) return;
    ready_ = false;
    ops_.stop(ops_.cookie);
    opps_ = {};
    level_ = 0;
}

Result DodgeA830Board27::setLevel(unsigned index)
{
    if (!ready_) return Result::NotReady;
    if (index >= opps_.count) return Result::Invalid;
    if (index == level_) return Result::Ok;
    auto result = ops_.vote(ops_.cookie, index + 1, opps_.levels[index], MaxPolls);
    if (result == Result::Ok) level_ = index;
    return result;
}

Result DodgeA830Board27::scale(uint32_t minimumKHz, uint32_t requestedKHz)
{
    if (!ready_) return Result::NotReady;
    if (minimumKHz > requestedKHz) return Result::Invalid;
    unsigned target = opps_.count - 1;
    while (target > 0 && opps_.levels[target].khz > requestedKHz) --target;
    if (opps_.levels[target].khz < minimumKHz) return Result::Invalid;

    // Read the hottest sampled GPU zone. An incomplete sample limits the
    // clock to the startup OPP. At 95 C use the lowest captured OPP.
    int hottest = -100000;
    bool complete = true;
    for (auto sensor : Facts.sensors) {
        int reading = 0;
        if (!ops_.temperature || !ops_.temperature(ops_.cookie, sensor, &reading)
            || reading < -40000 || reading > 150000) {
            complete = false;
        } else if (reading > hottest) {
            hottest = reading;
        }
    }
    if (hottest >= 95000) target = 0;
    else if ((!complete || hottest >= 85000) && target > opps_.initial) target = opps_.initial;
    return setLevel(target);
}
} // namespace DodgeGpu27
