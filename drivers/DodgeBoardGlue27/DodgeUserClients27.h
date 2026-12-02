// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::ipc27 {

enum class Service : uint8_t { Audio, Wifi, Bluetooth, Gpu, Security, NfcFp, Count };
enum class Status : uint8_t { Ok, BadArgument, Unsupported, NotReady, NotPrivileged, NotOpen };
constexpr uint32_t AllServices = (1u << static_cast<unsigned>(Service::Count)) - 1;
constexpr uint32_t WifiExchange = 0;
constexpr size_t MaxReply = 40;

struct Request {
    const uint64_t *scalars;
    uint32_t scalarCount;
    const void *input;
    size_t inputBytes;
    uint32_t scalarCapacity;
    size_t outputCapacity;
};
struct Reply {
    alignas(uint64_t) uint8_t bytes[MaxReply]{};
    size_t size = 0;
    uint64_t scalar = 0;
    uint32_t scalarCount = 0;
};

Status openStatus(Service, uint32_t type, bool administrator);
Status wifiExchange(const void *, size_t, size_t capacity, uint64_t session, Reply &);

class Connection {
public:
    bool start();
    bool close();
    Status dispatch(Service, uint32_t selector, const Request &, Reply &) const;
private:
    bool open_ = false;
};

} // namespace dodge::ipc27

#ifdef KERNEL
extern "C" uint32_t dodge_user_clients27_register();
extern "C" void dodge_wifi_control27_init(void);
#endif
