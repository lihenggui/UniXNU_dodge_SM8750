// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeThermalCpufreq.h"

namespace dodge::power {
namespace {

constexpr uint64_t TsensTm[] = {0x0c228000, 0x0c229000, 0x0c22a000, 0x0c22b000};
constexpr uint64_t TsensSrot[] = {0x0c222000, 0x0c223000, 0x0c224000, 0x0c225000};
constexpr uint64_t ScmiTx = 0x17b4e000, ScmiDoorbell = 0x17830104;
constexpr uint32_t ChannelStatus = 4, ChannelFlags = 0x10, Length = 0x14, Header = 0x18;
constexpr uint32_t Payload = 0x1c, PayloadWords = (0x200 - Payload) / 4;
constexpr uint32_t Free = 1, ChannelError = 2;
constexpr uint8_t Version = 0, Attributes = 1, DomainAttributes = 3, DescribeLevels = 4;
constexpr uint8_t LevelSet = 7, LevelGet = 8;
constexpr uint16_t AdcSdam = 0x9000;
constexpr uint8_t AdcHandshake = 0x45, AdcStatus = 0x46, AdcEoc = 0x4a, AdcClearEoc = 0x4b;
constexpr uint8_t AdcClearFault = 0x4e, AdcConfig = 0x4f, AdcChannel = 0x50;
constexpr uint8_t AdcData = 0x5c, AdcRequest = 0xe5;

#include "DodgeThermalZones.inc"

constexpr size_t ZoneCount = sizeof(BoardZones) / sizeof(*BoardZones);
static_assert(ZoneCount <= 92);

ThermalLevel worse(ThermalLevel a, ThermalLevel b)
{
    return a > b ? a : b;
}

} // namespace

const ThermalZone *thermalZones(size_t &count)
{
    count = ZoneCount;
    return BoardZones;
}

bool DodgePmk8550Adc::read(uint8_t offset, uint8_t *data, size_t size)
{
    return io_.read(io_.context, 0, AdcSdam + offset, data, size);
}

bool DodgePmk8550Adc::write(uint8_t offset, const uint8_t *data, size_t size)
{
    return io_.write(io_.context, 0, AdcSdam + offset, data, size);
}

bool DodgePmk8550Adc::writeByte(uint8_t offset, uint8_t value)
{
    return write(offset, &value, 1);
}

Result DodgePmk8550Adc::waitReady()
{
    for (unsigned i = 0; i < 150; ++i) {
        uint8_t handshake, request;
        if (!read(AdcHandshake, &handshake, 1) || !read(AdcRequest, &request, 1))
            return Result::Io;
        if (handshake == 1 && !request)
            return Result::Ok;
        io_.delayUs(io_.context, 100);
    }
    return Result::Timeout;
}

Result DodgePmk8550Adc::status(bool &eoc, bool &fault)
{
    uint8_t data[AdcEoc - AdcStatus + 1];
    if (!read(AdcStatus, data, sizeof(data)) || data[0] == 0xff)
        return Result::Io;
    fault = data[0] & 0x80;
    eoc = data[AdcEoc - AdcStatus] & 1;
    return Result::Ok;
}

Result DodgePmk8550Adc::clear(bool eoc, bool fault)
{
    auto result = waitReady();
    if (result != Result::Ok)
        return result;
    if ((eoc && !writeByte(AdcClearEoc, 1)) || (fault && !writeByte(AdcClearFault, 1)) ||
        !writeByte(AdcChannel, 0) || !writeByte(AdcRequest, 1))
        return Result::Io;
    result = waitReady();
    if (result == Result::Ok)
        result = status(eoc, fault);
    return result == Result::Ok && (eoc || fault) ? Result::Unverified : result;
}

Result DodgePmk8550Adc::temperature(uint16_t channel, int32_t &milliC)
{
    if (!io_.read || !io_.write || !io_.delayUs || !io_.profile || !io_.calibrate)
        return Result::Unsupported;
    if (quarantined_)
        return Result::Unverified;
    bool captured = false;
    for (const auto &zone : BoardZones)
        captured |= zone.bus == SensorBus::Adc && zone.channel == channel;
    if (!captured)
        return Result::Invalid;
    AdcProfile profile{};
    if (!io_.profile(io_.context, channel, profile) || profile.decimation > 2 ||
        profile.averaging > 7 || profile.settle > 15)
        return Result::Unverified;
    auto result = waitReady();
    bool eoc = false, fault = false;
    if (result == Result::Ok)
        result = status(eoc, fault);
    if (result == Result::Ok && (eoc || fault))
        result = clear(eoc, fault);
    if (result != Result::Ok)
        return result;
    uint8_t fields[7], seen[7];
    if (!read(AdcConfig, fields, sizeof(fields)))
        return Result::Io;
    fields[0] = static_cast<uint8_t>(channel >> 8);
    fields[1] = 0x80;  // Request immediate conversion on channel zero.
    fields[2] = 1;
    fields[3] = uint8_t((fields[3] & ~0x3c) | 0x10 | (profile.decimation << 2));
    fields[4] = uint8_t((fields[4] & ~7) | 0x80 | profile.averaging);
    fields[5] = static_cast<uint8_t>(channel);
    fields[6] = uint8_t((fields[6] & ~0x0f) | profile.settle);
    if (!write(AdcConfig, fields, sizeof(fields)) || !read(AdcConfig, seen, sizeof(seen)))
        return Result::Io;
    for (unsigned i = 0; i < sizeof(fields); ++i)
        if (fields[i] != seen[i])
            return Result::Unverified;
    quarantined_ = true;
    if (!writeByte(AdcRequest, 1))
        return Result::Io;

    for (unsigned i = 0; i < 500; ++i) {
        result = status(eoc, fault);
        if (result != Result::Ok)
            return result;
        if (fault || eoc) {
            uint8_t data[2]{};
            const bool readSample = !fault && read(AdcData, data, sizeof(data));
            result = clear(eoc, fault);
            if (result != Result::Ok)
                return result;
            quarantined_ = false;
            if (!readSample)
                return fault ? Result::Fault : Result::Io;
            const auto code = static_cast<uint16_t>(getLE(data, sizeof(data)));
            if (!code || code == UINT16_MAX || (!profile.gen4 && code >= 0x4000))
                return Result::Unverified;
            int32_t temperature;
            result = io_.calibrate(io_.context, channel, code, temperature);
            if (result == Result::Ok && (temperature < -50000 || temperature > 175000))
                return Result::Unverified;
            if (result == Result::Ok)
                milliC = temperature;
            return result;
        }
        io_.delayUs(io_.context, 1000);
    }
    return Result::Timeout;
}

Result DodgeThermal::read(const ThermalZone &zone, int32_t &milliC)
{
    Result result = Result::Unsupported;
    switch (zone.bus) {
    case SensorBus::Tsens: {
        if (!io_.read32)
            return Result::Unsupported;
        uint32_t control, ready;
        if (!io_.read32(io_.context, TsensSrot[zone.selector] + 4, control) ||
            !io_.read32(io_.context, TsensTm[zone.selector] + 0xe4, ready))
            return Result::Io;
        constexpr uint32_t enabled = 1 | (1u << 21);
        if (control == UINT32_MAX || ready == UINT32_MAX || (control & enabled) != enabled ||
            !(control & (1u << (zone.channel + 3))) || !(ready & 1))
            return Result::Unverified;
        for (unsigned attempt = 0; attempt < 3; ++attempt) {
            uint32_t status;
            if (!io_.read32(io_.context, TsensTm[zone.selector] + 0xa0 + 4 * zone.channel, status))
                return Result::Io;
            if (status != UINT32_MAX && (status & (1u << 21))) {
                const int32_t code = static_cast<int32_t>(status & 0xfff);
                milliC = (code >= 0x800 ? code - 0x1000 : code) * 100;
                result = Result::Ok;
                break;
            }
        }
        break;
    }
    case SensorBus::Adc:
        if (io_.readAdc)
            result = io_.readAdc(io_.context, zone.channel, milliC);
        break;
    case SensorBus::PmicAlarm:
        if (io_.readPmicAlarm)
            result = io_.readPmicAlarm(io_.context, zone.selector, zone.channel, milliC);
        break;
    case SensorBus::Qmi:
        if (io_.readQmi)
            result = io_.readQmi(io_.context, zone.channel, milliC);
        break;
    }
    if (result == Result::Ok && (milliC < -50000 || milliC > 175000))
        return Result::Unverified;
    return result;
}

Result DodgeThermal::sample(ThermalSnapshot &out)
{
    ThermalSnapshot result{};
    result.cpuSensorsValid[0] = result.cpuSensorsValid[1] = result.chargingAllowed = true;
    for (size_t i = 0; i < ZoneCount; ++i) {
        const auto &zone = BoardZones[i];
        auto &last = zones_[i];
        int32_t temp = 0;
        last.valid = read(zone, temp) == Result::Ok;
        if (last.valid)
            last.milliC = temp;
        else {
            ++result.missingSensors;
            for (unsigned domain = 0; domain < 2; ++domain)
                if (zone.cpuMask & (1u << domain))
                    result.cpuSensorsValid[domain] = false;
            if (zone.bus == SensorBus::Adc)
                result.chargingAllowed = false;
        }
        ThermalLevel level = ThermalLevel::Normal;
        for (unsigned j = 0; j < zone.tripCount; ++j) {
            const auto &trip = zone.trips[j];
            const uint16_t bit = uint16_t(1u << j);
            if (last.valid) {
                if (temp >= trip.milliC)
                    last.activeTrips |= bit;
                else if (temp < trip.milliC - trip.hysteresis)
                    last.activeTrips &= uint16_t(~bit);
            }
            if (last.activeTrips & bit)
                level = worse(level, trip.level);
        }
        result.global = worse(result.global, level);
        for (unsigned domain = 0; domain < 2; ++domain) {
            if ((zone.cpuMask & (1u << domain)) || level >= ThermalLevel::Hot)
                result.cpu[domain] = worse(result.cpu[domain], level);
        }
        if (level >= ThermalLevel::Hot || (zone.bus == SensorBus::Adc && level >= ThermalLevel::Severe))
            result.chargingAllowed = false;
        if (level == ThermalLevel::Critical)
            result.cutoffRequired = true;
    }
    sampled_ = true;
    out = result;
    return result.missingSensors ? Result::Unverified : Result::Ok;
}

Result DodgeThermal::status(size_t zone, ZoneStatus &out) const
{
    if (zone >= ZoneCount)
        return Result::Invalid;
    if (!sampled_)
        return Result::Unverified;
    out = zones_[zone];
    return out.valid ? Result::Ok : Result::Unverified;
}

Result DodgeCpuFreq::waitFree(unsigned polls)
{
    for (unsigned i = 0; i < polls; ++i) {
        uint32_t status;
        if (!io_.read32(io_.context, ScmiTx + ChannelStatus, status) ||
            (status & ~(Free | ChannelError)))
            return Result::Io;
        if (status & Free)
            return status & ChannelError ? Result::Io : Result::Ok;
        io_.delayUs(io_.context, 10);
    }
    return Result::Timeout;
}

Result DodgeCpuFreq::call(uint8_t message, const uint32_t *args, unsigned argCount,
                           uint32_t *out, unsigned &outCount)
{
    if (!io_.read32 || !io_.write32 || !io_.barrier || !io_.delayUs)
        return Result::Unsupported;
    if (quarantined_)
        return Result::Unverified;
    auto result = waitFree(1000);
    if (result != Result::Ok)
        return result == Result::Timeout ? Result::Busy : result;
    const uint32_t header = message | (0x13u << 10) | ((token_++ & 0x3ff) << 18);
    const auto write = [&](uint32_t offset, uint32_t value) {
        return io_.write32(io_.context, ScmiTx + offset, value);
    };
    const auto read = [&](uint32_t offset, uint32_t &value) {
        return io_.read32(io_.context, ScmiTx + offset, value);
    };
    quarantined_ = true;
    if (!write(ChannelStatus, 0) || !write(ChannelFlags, 0) ||
        !write(Length, 4 + 4 * argCount) || !write(Header, header))
        return Result::Io;
    for (unsigned i = 0; i < argCount; ++i)
        if (!write(Payload + 4 * i, args[i]))
            return Result::Io;
    io_.barrier(io_.context);
    if (!io_.write32(io_.context, ScmiDoorbell, 1))
        return Result::Io;
    result = waitFree(5000);
    if (result != Result::Ok)
        return result;
    io_.barrier(io_.context);
    uint32_t reply, length, status;
    if (!read(Header, reply) || !read(Length, length) || !read(Payload, status))
        return Result::Io;
    if (reply != header || length < 8 || length % 4 || length > 4 + 4 * PayloadWords)
        return Result::Unverified;
    if (status) {
        quarantined_ = false;
        switch (signedWord(status)) {
        case -1: return Result::Unsupported;
        case -6: return Result::Busy;
        default: return Result::Io;
        }
    }
    const unsigned words = (length - 8) / 4;
    if (words > outCount)
        return Result::Unverified;
    for (unsigned i = 0; i < words; ++i)
        if (!read(Payload + 4 + 4 * i, out[i]))
            return Result::Io;
    outCount = words;
    quarantined_ = false;
    return Result::Ok;
}

Result DodgeCpuFreq::discoverDomain(unsigned domain, uint32_t version, Table &table)
{
    uint32_t words[PayloadWords - 1]{};
    unsigned count = sizeof(words) / sizeof(*words);
    auto result = call(DomainAttributes, &domain, 1, words, count);
    if (result != Result::Ok)
        return result;
    if (count < 8 || !(words[0] & (1u << 30)))
        return Result::Unsupported;
    const bool v4 = version == 4;
    const bool indexed = v4 && (words[0] & (1u << 25));
    const uint32_t sustainedKhz = words[2], sustainedLevel = words[3];
    const unsigned stride = v4 ? 5 : 3;
    unsigned expected = 0;
    do {
        const uint32_t args[] = {domain, table.count};
        count = sizeof(words) / sizeof(*words);
        result = call(DescribeLevels, args, 2, words, count);
        if (result != Result::Ok)
            return result;
        if (!count)
            return Result::Unverified;
        const unsigned returned = words[0] & 0xfff, remaining = words[0] >> 16;
        const unsigned total = table.count + returned + remaining;
        if (!returned || total > MaxOpps || count != 1 + returned * stride ||
            (expected && total != expected))
            return Result::Unverified;
        expected = total;
        for (unsigned i = 0; i < returned; ++i) {
            const uint32_t *entry = words + 1 + i * stride;
            uint64_t khz = v4 ? entry[3] : 0;
            if (!khz && sustainedKhz && sustainedLevel)
                khz = uint64_t(entry[0]) * sustainedKhz / sustainedLevel;
            if (khz < 100000 || khz > 5000000)
                return Result::Unverified;
            const uint32_t key = indexed ? entry[4] : entry[0];
            unsigned pos = 0;
            for (unsigned j = 0; j < table.count; ++j) {
                if (table.levels[j].key == key || table.levels[j].khz == khz)
                    return Result::Unverified;
                if (table.levels[j].khz < khz)
                    ++pos;
            }
            for (unsigned j = table.count; j > pos; --j)
                table.levels[j] = table.levels[j - 1];
            table.levels[pos] = {static_cast<uint32_t>(khz), key, entry[2] & 0xffff};
            ++table.count;
        }
    } while (table.count < expected);
    return Result::Ok;
}

Result DodgeCpuFreq::discover()
{
    ready_ = false;
    uint32_t words[4]{};
    unsigned count = sizeof(words) / sizeof(*words);
    auto result = call(Version, nullptr, 0, words, count);
    if (result != Result::Ok)
        return result;
    const uint32_t version = words[0] >> 16;
    if (count != 1 || (version != 3 && version != 4))
        return Result::Unsupported;
    count = sizeof(words) / sizeof(*words);
    result = call(Attributes, nullptr, 0, words, count);
    if (result != Result::Ok)
        return result;
    if (!count || (words[0] & 0xffff) < 2)
        return Result::Unverified;
    Table next[2]{};
    for (unsigned domain = 0; domain < 2; ++domain) {
        result = discoverDomain(domain, version, next[domain]);
        if (result != Result::Ok)
            return result;
        tables_[domain] = next[domain];
        unsigned index;
        result = readLevel(domain, index);
        if (result != Result::Ok)
            return result;
    }
    ready_ = true;
    return Result::Ok;
}

const CpuOpp *DodgeCpuFreq::opps(Cluster cluster, size_t &count) const
{
    const unsigned domain = static_cast<unsigned>(cluster);
    count = ready_ && domain < 2 ? tables_[domain].count : 0;
    return count ? tables_[domain].levels : nullptr;
}

unsigned DodgeCpuFreq::ceiling(unsigned domain, const ThermalSnapshot &thermal) const
{
    const unsigned top = tables_[domain].count - 1;
    if (!thermal.cpuSensorsValid[domain] || thermal.cpu[domain] >= ThermalLevel::Hot)
        return 0;
    switch (thermal.cpu[domain]) {
    case ThermalLevel::Normal: return top;
    case ThermalLevel::Passive: return top / 2;
    case ThermalLevel::Severe: return top / 4;
    default: return 0;
    }
}

Result DodgeCpuFreq::readLevel(unsigned domain, unsigned &index)
{
    uint32_t key;
    unsigned count = 1;
    auto result = call(LevelGet, &domain, 1, &key, count);
    if (result != Result::Ok)
        return result;
    if (count != 1)
        return Result::Unverified;
    const auto &table = tables_[domain];
    for (unsigned i = 0; i < table.count; ++i) {
        if (table.levels[i].key == key) {
            index = i;
            return Result::Ok;
        }
    }
    return Result::Unverified;
}

Result DodgeCpuFreq::setLevel(unsigned domain, unsigned index)
{
    const auto &opp = tables_[domain].levels[index];
    const uint32_t args[] = {domain, opp.key};
    unsigned count = 0;
    auto result = call(LevelSet, args, 2, nullptr, count);
    if (result != Result::Ok)
        return result;
    io_.delayUs(io_.context, opp.latencyUs);
    unsigned actual;
    result = readLevel(domain, actual);
    if (result != Result::Ok)
        return result;
    if (actual > index)
        return Result::Unverified;
    return Result::Ok;
}

Result DodgeCpuFreq::apply(Cluster cluster, uint32_t requested, const ThermalSnapshot &thermal, uint32_t &actual)
{
    const unsigned domain = static_cast<unsigned>(cluster);
    if (domain >= 2)
        return Result::Invalid;
    if (!ready_)
        return Result::Unverified;
    const auto &table = tables_[domain];
    if (requested < table.levels[0].khz)
        return Result::Unsafe;
    unsigned target = ceiling(domain, thermal);
    while (table.levels[target].khz > requested)
        --target;
    auto result = setLevel(domain, target);
    if (result != Result::Ok)
        return result;
    unsigned index;
    result = readLevel(domain, index);
    if (result == Result::Ok && index > target)
        return Result::Unverified;
    if (result == Result::Ok)
        actual = table.levels[index].khz;
    return result;
}

Result DodgeCpuFreq::enforce(const ThermalSnapshot &thermal)
{
    if (!ready_)
        return Result::Unverified;
    Result result = Result::Ok;
    for (unsigned domain = 0; domain < 2; ++domain) {
        const unsigned limit = ceiling(domain, thermal);
        unsigned index;
        auto current = readLevel(domain, index);
        if (current != Result::Ok || index > limit)
            current = setLevel(domain, limit);
        if (current != Result::Ok)
            result = current;
    }
    return result;
}

} // namespace dodge::power
