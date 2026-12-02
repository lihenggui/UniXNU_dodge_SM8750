// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::nfcfp27 {

enum class Result {
    Ok, Unavailable, Invalid, Busy, Io, Timeout, Protocol, Unsupported, NoSpace,
    TagLost, Rejected, Denied, Fault
};

} // namespace dodge::nfcfp27
