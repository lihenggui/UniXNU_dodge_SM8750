// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeBoardRegistry27.h"
#include "../DodgeSm8750Platform/Sm8750Clock.h"
#include "../DodgeSm8750Platform/Sm8750TlmmSpmi.h"
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>

namespace dodge::board27 {

class MmioWindow {
public:
    MmioWindow() = default;
    ~MmioWindow() { reset(); }
    MmioWindow(const MmioWindow &) = delete;
    MmioWindow &operator=(const MmioWindow &) = delete;

    sm8750::Mmio callbacks();
    void reset();

private:
    friend class DodgeBoardGlue27;
    IOMemoryMap *mapping_ = nullptr;
    uint32_t bytes_ = 0;

    static uint32_t read(void *, uint32_t);
    static void write(void *, uint32_t, uint32_t);
    static void delay(void *, unsigned);
    bool valid(uint32_t offset) const;
};

// These calls run on the subsystem owner's serialized work loop. Quiesce the
// device before resetting a mapping, and pair each clock vote with a release.
class DodgeBoardGlue27 : public IOService {
    OSDeclareDefaultStructors(DodgeBoardGlue27)
public:
    bool start(IOService *) override;
    void stop(IOService *) override;
    void free() override;

    IOReturn map(Subsystem, IOService *provider, unsigned range, MmioWindow &);
    IOReturn installInterrupt(Subsystem, IOService *provider, int source,
                              OSObject *owner, IOInterruptEventSource::Action, IOWorkLoop *,
                              IOInterruptEventSource *&out);
    static void removeInterrupt(IOWorkLoop *, IOInterruptEventSource *);
    sm8750::Status clock(sm8750::ClockController &, sm8750::Branch, bool enable, unsigned polls);
    sm8750::Status gpio(sm8750::Tlmm &, unsigned pin, bool &level);

private:
    Node root_ = nullptr;
    Node routes_[Count]{};
    Registry *registry_ = nullptr;
    alignas(Registry) unsigned char registryStorage_[sizeof(Registry)];

    bool matches(Subsystem, IOService *) const;
    void clearRegistry();
};

} // namespace dodge::board27

extern "C" void dodge_board_glue27_init();
