#!/usr/bin/env python3
"""Build and host-test the Dodge iPadOS 27 sensors driver archive."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

import sys

# These builders share the same Mach-O and sanitizer verification pipeline.
sys.dont_write_bytecode = True
from build_dodge_audio27 import run


if __name__ == "__main__":
    run("sensors", "DodgeSensors27", __file__, [
        "SLPI QRTR service lookup and SSC clock correlation",
        "Application processor Hall interrupt and vendor flicker sample provider",
        "IOHIDEventService registration and iPadOS event dispatch",
    ])
