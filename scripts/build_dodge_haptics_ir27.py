#!/usr/bin/env python3
"""Build and verify the Dodge iPadOS 27 buttons, Hall, haptics and IR archive."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from build_dodge_input27 import build


if __name__ == "__main__":
    try:
        build("haptics-ir", "DodgeHapticsIr27", builders=(Path(__file__).resolve(),),
              evidence={
                  "scope": "host models for SPMI, Hall I2C and Kookong SPI",
                  "hall_centers": "supplied by board calibration",
                  "actuator_limits": "supplied by board qualification",
              })
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"DodgeHapticsIr27 build failed: {error}")
