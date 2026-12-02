#!/usr/bin/env python3
"""Build and verify dodge-btd and its CoreAudio PCM handoff bundle."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "userspace/DodgeAudioHal27"))
from build_support import Build, build_args, host_audio_include


def main():
    build = Build("DodgeBluetoothUserspace27", "bluetooth-userspace", build_args(__doc__))
    try:
        plugin = Path(__file__).resolve().parents[1] / "userspace/DodgeAudioHal27/DodgeAudioPlugIn.cpp"
        daemon = build.source / "DodgeBtDaemon27.cpp"
        executable = build.payload / "dodge-btd"
        build.target([daemon, build.source / "DodgeBtService.cpp"], executable, ["IOKit", "CoreFoundation"])
        build.binary(executable)
        build.launchd("org.unixnu.dodge.btd", executable.name, MachServices={"org.unixnu.dodge.btd": True})
        build.plugin("DodgeBTAudioHAL", "DodgeBTAudioPlugInFactory", "org.unixnu.dodge.btaudio",
                     "6774A66B-5CB9-439E-B957-D33F2F4A99C4",
                     ["-DDODGE_BT_AUDIO_PLUGIN", plugin, build.source / "DodgeBTAudioLink.cpp", daemon],
                     ["CoreFoundation"], AudioServerPlugIn_MachServices=["org.unixnu.dodge.btd"])
        tests = build.host("bluetooth", [daemon, plugin], include=[
            "-DDODGE_BT_AUDIO_PLUGIN", *host_audio_include(build)])
        build.finish(tests, "Linux HCI discovery, Classic SSP, generation recovery and profile PCM handoff.",
                     profiles=["A2DP", "HFP", "LE Audio"], launchd_cache="launchd-cache.plist",
                     device_dependencies=["DodgeBluetooth27 IOKit user-client and HCI/IBS/TLV firmware service",
                                          "Bluetooth profile negotiation, media codecs and airborne validation",
                                          "iPadOS launchd, XPC and AudioServerPlugIn loading"])
    finally:
        build.close()


if __name__ == "__main__":
    main()
