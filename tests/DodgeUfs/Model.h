// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeUfsController.h"
#include "DodgeUfsWire.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <utility>
#include <vector>

namespace model {
using namespace dodge::ufs;

constexpr uint64_t Host = 0x1d84000, QueueConfig = 0x1da0000, Doorbells = 0x1da5000;
constexpr uint64_t CapacityBlocks = 2000000;
constexpr uint8_t RpmbLun = 0xc4;
using Block = std::array<uint8_t, PageBytes>;
using Key = std::pair<uint8_t, uint64_t>;

inline void frameMac(uint8_t region, const uint8_t *p, unsigned count, uint8_t digest[32]) {
    const uint8_t key[8]{0x7a, 0xb1, 0x55, 0xc8, 0x99, 0xe5, 0x70, region};
    std::vector<uint8_t> authenticated;
    for (unsigned i = 0; i < count; ++i, p += 512)
        authenticated.insert(authenticated.end(), p + 228, p + 512);
    unsigned bytes = 0;
    assert(HMAC(EVP_sha256(), key, sizeof(key), authenticated.data(), authenticated.size(), digest, &bytes));
    assert(bytes == 32);
}

struct Model {
    struct Allocation { void *cpu; size_t bytes; };
    struct Job { TransferDescriptor *entry; TransferDescriptor captured; int queue; bool held; };
    struct Ring { uint32_t sqHead = 0, cqTail = 0; unsigned submissions = 0, wraps = 0; };

    std::mutex mutex;
    std::map<uint64_t, uint32_t> mmio;
    std::map<uint64_t, Allocation> dma;
    std::map<Key, Block> durable, cached;
    std::vector<Job> jobs;
    std::vector<std::pair<unsigned, unsigned>> log;
    Ring rings[8]{};
    unsigned legacyWrites = 0, releases = 0, allocations = 0, resets = 0;
    unsigned fences = 0, initPolls = 0, links = 0, flushes = 0, dmaPrds = 0;
    unsigned rpmbCounter = 7, failAllocation = 0, setInit = 0;
    bool hangNext = false, stuck = false, fenceSucceeds = false, checkCondition = false;
    bool badCqe = false, badTag = false, shortData = false, badDescriptor = false;
    bool linkFail = false, prepareFail = false, resetFail = false, forceUicTimeout = false;
    bool invalidDma = false, power = false;
    enum class RpmbFault { None, Mac, Nonce, DeviceResult, Counter };
    RpmbFault rpmbFault = RpmbFault::None;

    uint64_t time = 0, iova = UINT64_C(0x100001000);
    uint8_t rpmbRegion = 0;
    std::vector<uint8_t> rpmbPending;
    std::array<std::array<std::array<uint8_t, 256>, 32>, 4> rpmbStorage{};

    explicit Model(bool use32Bit = false) {
        mmio[Host] = 0x6000001f | (use32Bit ? 0 : 0x1000000);
        mmio[Host + 8] = 0x400;
        mmio[Host + 4] = 0x00e00007;
        if (use32Bit) iova = 0x1000;
    }
    ~Model() { assert(dma.empty() && jobs.empty()); }

    void *lookup(uint64_t address, size_t bytes) {
        auto it = dma.upper_bound(address);
        assert(it != dma.begin());
        --it;
        const auto offset = address - it->first;
        assert(offset <= it->second.bytes && bytes <= it->second.bytes - offset);
        return static_cast<uint8_t *>(it->second.cpu) + offset;
    }

    uint64_t base(uint64_t reg) {
        return uint64_t(mmio[reg + 4]) << 32 | mmio[reg];
    }

    void hardwareStop() {
        jobs.clear();
        mmio[Host + 0x20] = mmio[Host + 0x30] = mmio[Host + 0x34] = 0;
        mmio[Host + 0x58] = mmio[Host + 0x300] = 0;
        for (unsigned i = 0; i < 8; ++i) {
            rings[i].sqHead = rings[i].cqTail = 0;
            for (unsigned offset : {0, 4, 0x80, 0x84, 0xc0, 0xc4})
                mmio[Doorbells + i * 0x100 + offset] = 0;
            mmio[QueueConfig + i * 0x40] = mmio[QueueConfig + i * 0x40 + 0x20] = 0;
        }
    }

    void queue(TransferDescriptor *utrd, int id) {
        assert(utrd->ocs == 15 && utrd->commandIova % 128 == 0);
        assert(utrd->responseWords == 128 && utrd->responseOffsetWords == 32 && utrd->prdOffsetWords == 160);
        assert((utrd->header & 0x11000000) == 0x11000000);
        jobs.push_back({utrd, *utrd, id, std::exchange(hangNext, false)});
    }

    void write(uint64_t address, uint32_t value) {
        assert(power);
        if (address == Host + 0x34) {
            if (!value && !stuck) hardwareStop();
            if (value) {
                mmio[address] = 1;
                mmio[Host + 0x30] = 8;
            }
            return;
        }
        if (address == Host + 0x20) {
            mmio[address] &= ~value;
            return;
        }
        if (address >= Doorbells && address < Doorbells + 0x800 && (address & 0xff) == 0xc0) {
            mmio[address] &= ~value;
            return;
        }
        mmio[address] = value;
        if (address == Host + 0x90) {
            if (forceUicTimeout) return;
            if (value == 0x16) {
                ++links;
                mmio[Host + 0x98] = linkFail ? 1 : 0;
                if (!linkFail) mmio[Host + 0x30] |= 7;
                mmio[Host + 0x20] |= 0x100;
            } else {
                assert(value == 1 || value == 3);
                const auto mib = mmio[Host + 0x94] >> 16;
                mmio[Host + 0x98] = mib == 0x1571 || mib == 0x1568 ? 0 : 1;
                mmio[Host + 0x9c] = mib == 0x1571 ? 0x11 : 5;
            }
            mmio[Host + 0x20] |= 0x400;
        }
        if (address == Host + 0x58) {
            ++legacyWrites;
            assert(mmio[Host + 0x60] == 1 && mmio[Host + 0x300] == 0 && value);
            const auto tag = unsigned(__builtin_ctz(value));
            mmio[address] = value;
            for (const auto &job : jobs) {
                if (job.queue != -1) continue;
                const auto *ucd = static_cast<CommandDescriptor *>(lookup(job.captured.commandIova, 640));
                mmio[address] |= 1U << ucd->request[3];
            }
            queue(static_cast<TransferDescriptor *>(lookup(base(Host + 0x50), 1024)) + tag, -1);
        }
        if (address < Doorbells || address >= Doorbells + 0x800 || (address & 0xff) != 4) return;

        const unsigned id = unsigned((address - Doorbells) / 0x100);
        const uint64_t cfg = QueueConfig + id * 0x40;
        assert(mmio[Host + 0x300] == 1 && (mmio[cfg] >> 31) && (mmio[cfg + 0x20] >> 31));
        assert(((mmio[cfg] >> 16) & 31) == id);
        const auto sqOffset = uint32_t(Doorbells - Host + id * 0x100);
        assert(mmio[cfg + 0x0c] == sqOffset && mmio[cfg + 0x10] == sqOffset + 0x40);
        assert(mmio[cfg + 0x2c] == sqOffset + 0x80 && mmio[cfg + 0x30] == sqOffset + 0xc0);
        const uint32_t ringBytes = ((mmio[cfg] & 0xffff) + 1) * 4;
        assert(value < ringBytes && value % 32 == 0);
        auto &ring = rings[id];
        while (ring.sqHead != value) {
            queue(static_cast<TransferDescriptor *>(lookup(base(cfg + 4) + ring.sqHead, 32)), int(id));
            ring.sqHead = (ring.sqHead + 32) % ringBytes;
            ++ring.submissions;
            if (!ring.sqHead) ++ring.wraps;
        }
        mmio[address - 4] = ring.sqHead;
    }

    std::vector<uint8_t> fetch(const CommandDescriptor &ucd, const Job &job) {
        const uint32_t expected = wire::be32(ucd.request + 12);
        std::vector<uint8_t> result(expected);
        unsigned offset = 0;
        for (unsigned i = 0; i < job.captured.prdCount; ++i) {
            const auto &prd = ucd.prdt[i];
            const uint32_t n = prd.bytesMinusOne + 1;
            assert(!prd.reserved && n && n <= PageBytes && n <= expected - offset);
            assert((prd.iova % PageBytes) + n <= PageBytes && ((prd.iova | n) & 3) == 0);
            if (ucd.request[1] & 0x20) memcpy(result.data() + offset, lookup(prd.iova, n), n);
            offset += n;
        }
        assert(offset == expected);
        dmaPrds = job.captured.prdCount;
        return result;
    }

    void putData(const CommandDescriptor &ucd, unsigned prds, const std::vector<uint8_t> &bytes) {
        size_t offset = 0;
        for (unsigned i = 0; i < prds; ++i) {
            const auto &prd = ucd.prdt[i];
            const size_t n = prd.bytesMinusOne + 1;
            assert(offset <= bytes.size() && n <= bytes.size() - offset);
            memcpy(lookup(prd.iova, n), bytes.data() + offset, n);
            offset += n;
        }
        assert(offset == bytes.size());
    }

    void rpmb(const uint8_t *cdb, std::vector<uint8_t> &data, uint8_t *rsp) {
        const uint8_t region = cdb[2];
        assert(cdb[1] == 0xec && region < 4 && cdb[3] == 1 && cdb[4] == 0);
        assert(wire::be32(cdb + 6) == data.size() && data.size() % 512 == 0);
        if (cdb[0] == 0xa2) {
            assert(!rpmbPending.empty() && rpmbRegion == region && rpmbPending.size() == data.size());
            data.swap(rpmbPending);
            rpmbPending.clear();
            return;
        }
        const uint16_t type = wire::be16(data.data() + 510);
        if (type == 5) {
            assert(!rpmbPending.empty() && rpmbRegion == region && data.size() == 512);
            return;
        }
        rpmbRegion = region;
        const uint16_t address = wire::be16(data.data() + 504);
        const auto count = wire::be16(data.data() + 506);
        if ((type == 3 || type == 4) && (!count || address + count > rpmbStorage[region].size())) {
            rsp[7] = 2;
            return;
        }
        const unsigned responseCount = type == 4 ? count : 1;
        rpmbPending.assign(responseCount * 512, 0);
        if (type == 3) {
            uint8_t mac[32];
            assert(data.size() == unsigned(count) * 512);
            frameMac(region, data.data(), count, mac);
            if (!wire::equal(mac, data.data() + (count - 1) * 512 + 196, sizeof(mac)) ||
                wire::be32(data.data() + 500) != rpmbCounter) {
                wire::putBe16(rpmbPending.data() + 508, 3);
            } else {
                for (unsigned i = 0; i < count; ++i)
                    memcpy(rpmbStorage[region][address + i].data(), data.data() + i * 512 + 228, 256);
                ++rpmbCounter;
            }
        }
        for (unsigned i = 0; i < responseCount; ++i) {
            auto *frame = rpmbPending.data() + i * 512;
            wire::putBe16(frame + 510, uint16_t(type << 8));
            wire::putBe16(frame + 504, address);
            wire::putBe16(frame + 506, count);
            wire::putBe32(frame + 500, rpmbCounter - (rpmbFault == RpmbFault::Counter ? 1 : 0));
            if (type != 3) memcpy(frame + 484, data.data() + 484, 16);
            if (type == 4) memcpy(frame + 228, rpmbStorage[region][address + i].data(), 256);
            if (rpmbFault == RpmbFault::Nonce) frame[484] ^= 1;
            if (rpmbFault == RpmbFault::DeviceResult) wire::putBe16(frame + 508, 0x80);
        }
        frameMac(region, rpmbPending.data(), responseCount, rpmbPending.data() + (responseCount - 1) * 512 + 196);
        if (rpmbFault == RpmbFault::Mac) rpmbPending[(responseCount - 1) * 512 + 196] ^= 1;
    }

    void scsi(CommandDescriptor &ucd, const Job &job) {
        auto *rsp = ucd.response;
        const auto *cmd = ucd.request + 16;
        const uint8_t lun = ucd.request[2];
        log.emplace_back(lun, cmd[0]);
        const uint32_t dir = job.captured.header >> 25 & 3;
        assert((dir == 1 ? 0x20 : dir == 2 ? 0x40 : 0) == ucd.request[1]);
        auto data = fetch(ucd, job);
        if (std::exchange(checkCondition, false)) {
            rsp[7] = 2;
            rsp[33] = 3;
            rsp[34] = 0x70;
            return;
        }
        if (std::exchange(shortData, false)) {
            rsp[1] = 0x20;
            wire::putBe32(rsp + 12, 4);
            return;
        }
        switch (cmd[0]) {
            case 0: assert(data.empty()); break;
            case 0x12:
                assert(cmd[4] == 36 && data.size() == 36);
                data[4] = 31;
                memcpy(data.data() + 8, "DODGE   UFS MODEL       1234", 28);
                break;
            case 0x9e:
                assert(cmd[1] == 0x10 && data.size() == 32 && wire::be32(cmd + 10) == data.size());
                wire::putBe32(data.data() + 4, CapacityBlocks - 1);
                wire::putBe32(data.data() + 8, PageBytes);
                break;
            case 0x28:
            case 0x2a: {
                const uint32_t lba = wire::be32(cmd + 2);
                const uint32_t count = wire::be16(cmd + 7);
                assert(lun < 0x80 && count && data.size() == count * PageBytes && lba + count <= CapacityBlocks);
                for (unsigned i = 0; i < count; ++i) {
                    const Key key{lun, lba + i};
                    uint8_t *p = data.data() + i * PageBytes;
                    if (cmd[0] == 0x28) {
                        if (const auto found = cached.find(key); found != cached.end())
                            memcpy(p, found->second.data(), PageBytes);
                        else if (const auto found = durable.find(key); found != durable.end())
                            memcpy(p, found->second.data(), PageBytes);
                    } else if (cmd[1] & 8) {
                        cached.erase(key);
                        memcpy(durable[key].data(), p, PageBytes);
                    } else {
                        memcpy(cached[key].data(), p, PageBytes);
                    }
                }
                break;
            }
            case 0x35:
                assert(cmd[1] == 0 && data.empty());
                ++flushes;
                for (auto it = cached.begin(); it != cached.end();) {
                    if (it->first.first == lun) {
                        durable[it->first] = it->second;
                        it = cached.erase(it);
                    } else ++it;
                }
                break;
            case 0xb5:
            case 0xa2:
                assert(lun == RpmbLun);
                rpmb(cmd, data, rsp);
                break;
            default: assert(false);
        }
        if (dir == 2 && !rsp[7]) putData(ucd, job.captured.prdCount, data);
    }

    void complete(unsigned index) {
        assert(index < jobs.size());
        const Job job = jobs[index];
        jobs.erase(jobs.begin() + index);
        auto &ucd = *static_cast<CommandDescriptor *>(lookup(job.captured.commandIova, sizeof(CommandDescriptor)));
        auto *rsp = ucd.response;
        const auto *cmd = ucd.request;
        rsp[2] = cmd[2];
        rsp[3] = cmd[3] ^ std::exchange(badTag, false);
        if (cmd[0] == 0) rsp[0] = 0x20;
        else if (cmd[0] == 1) {
            rsp[0] = 0x21;
            scsi(ucd, job);
        } else {
            assert(cmd[0] == 0x16);
            rsp[0] = 0x36;
            memcpy(rsp + 12, cmd + 12, 4);
            if (cmd[12] == 6) {
                assert(cmd[5] == 0x81 && cmd[13] == 1);
                ++setInit;
                initPolls = 2;
            } else if (cmd[12] == 5) {
                assert(cmd[5] == 1 && cmd[13] == 1);
                rsp[23] = initPolls && --initPolls;
            } else {
                assert(cmd[12] == 1 && cmd[5] == 1);
                if (wire::be16(cmd + 18) < 8) rsp[6] = 0xf9;
                wire::putBe16(rsp + 10, 8);
                wire::putBe16(rsp + 18, 8);
                rsp[32] = std::exchange(badDescriptor, false) ? 9 : 8;
                rsp[33] = cmd[13];
                rsp[34] = cmd[14];
            }
        }
        if (job.queue < 0) {
            job.entry->ocs = 0;
            mmio[Host + 0x58] &= ~(1U << cmd[3]);
            mmio[Host + 0x20] |= 1;
        } else {
            const unsigned id = unsigned(job.queue);
            auto &ring = rings[id];
            const auto cfg = QueueConfig + id * 0x40;
            const auto db = Doorbells + id * 0x100;
            const uint32_t bytes = ((mmio[cfg + 0x20] & 0xffff) + 1) * 4;
            const auto next = (ring.cqTail + 32) % bytes;
            assert(next != mmio[db + 0x80]);
            auto *cqe = static_cast<CompletionEntry *>(lookup(base(cfg + 0x24) + ring.cqTail, 32));
            *cqe = {};
            cqe->commandIovaAndQueue = std::exchange(badCqe, false) ? 0x1000 : job.captured.commandIova | id;
            ring.cqTail = next;
            mmio[db + 0x84] = next;
            mmio[db + 0xc0] |= 1;
            mmio[Host + 0x20] |= 1U << 20;
        }
    }

    void tick(uint32_t delay) {
        time += delay;
        for (unsigned i = 0; i < jobs.size();) {
            if (jobs[i].held) ++i;
            else complete(i);
        }
    }

    Platform platform() {
        return {this,
            [](void *p, uint64_t a) { auto &m = *static_cast<Model *>(p); assert(m.power); return m.mmio[a]; },
            [](void *p, uint64_t a, uint32_t v) { static_cast<Model *>(p)->write(a, v); },
            [](void *p, size_t bytes, size_t alignment, bool address64, Dma &out) {
                auto &m = *static_cast<Model *>(p);
                if (m.failAllocation && !--m.failAllocation) return false;
                void *cpu = nullptr;
                assert(posix_memalign(&cpu, alignment, bytes) == 0);
                m.iova = (m.iova + alignment - 1) & ~(alignment - 1);
                uint64_t address = m.iova;
                if (std::exchange(m.invalidDma, false)) address = 0x100000000;
                else m.iova += bytes;
                assert(address64 || m.iova <= UINT32_MAX);
                assert(m.dma.emplace(address, Allocation{cpu, bytes}).second);
                out = {cpu, address};
                ++m.allocations;
                return true;
            },
            [](void *p, Dma d, size_t bytes) {
                auto &m = *static_cast<Model *>(p);
                const auto it = m.dma.find(d.iova);
                assert(it != m.dma.end() && it->second.cpu == d.cpu && it->second.bytes == bytes);
                for (const auto &job : m.jobs) {
                    const auto &ucd = *static_cast<CommandDescriptor *>(m.lookup(job.captured.commandIova, 640));
                    assert(job.captured.commandIova < d.iova || job.captured.commandIova - d.iova >= bytes);
                    for (unsigned i = 0; i < job.captured.prdCount; ++i)
                        assert(ucd.prdt[i].iova < d.iova || ucd.prdt[i].iova - d.iova >= bytes);
                }
                free(it->second.cpu);
                m.dma.erase(it);
                ++m.releases;
            },
            [](void *p) { auto &m = *static_cast<Model *>(p); m.power = !m.prepareFail; return m.power; },
            [](void *p) {
                auto &m = *static_cast<Model *>(p);
                if (m.resetFail) return false;
                ++m.resets;
                m.cached.clear();
                m.rpmbPending.clear();
                return true;
            },
            [](void *p) {
                auto &m = *static_cast<Model *>(p);
                ++m.fences;
                if (!m.fenceSucceeds) return false;
                m.stuck = false;
                m.hardwareStop();
                return true;
            },
            [](void *p) { static_cast<Model *>(p)->mutex.lock(); },
            [](void *p) { static_cast<Model *>(p)->mutex.unlock(); },
            [](void *p) { return static_cast<Model *>(p)->time; },
            [](void *p, uint32_t delay) { static_cast<Model *>(p)->tick(delay); }};
    }
};

inline Config config(Mode mode, bool interrupts = true) {
    Config config;
    config.mode = mode;
    config.queues = 2;
    config.depth = 4;
    config.interrupts = interrupts;
    config.controlTimeoutUs = 10000;
    config.commandTimeoutUs = 100;
    return config;
}

} // namespace model
