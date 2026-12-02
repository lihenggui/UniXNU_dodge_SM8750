#!/usr/bin/env python3
"""Build and validate the Dodge iPadOS 27 NFC/fingerprint archive."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from build_dodge_camera27 import build_driver  # noqa: E402


def main():
    build_driver("DodgeNfcFp27", "nfc-fp", ("DodgeSn220Nfc27", "DodgeUltrasonicFp27"),
                 "hardware/dodge-haptics-nfc-fp.json", Path(__file__).resolve(),
                 {"nfc": "mocked I2C/GPIO, NCI 2.x A/B/F polling, Type 4 NDEF",
                  "fingerprint": "mocked SPI/IRQ and sensor profile",
                  "apple_frameworks": "Core NFC adapter contract tested on host",
                  "apple_sep_biometrics": "denied for every capture and claim"})


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"DodgeNfcFp27 build failed: {error}")
