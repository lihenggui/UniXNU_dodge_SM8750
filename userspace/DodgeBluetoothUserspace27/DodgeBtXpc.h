// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <xpc/xpc.h>

// The iOS 27 SDK's libxpc exports this entry point for system launchd jobs.
// Its public SDK declaration is restricted to macOS clients.
extern "C" xpc_connection_t dodgeMachService(const char *, dispatch_queue_t, uint64_t)
    __asm__("_xpc_connection_create_mach_service");
