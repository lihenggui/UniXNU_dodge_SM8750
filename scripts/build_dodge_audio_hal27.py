#!/usr/bin/env python3
"""Build and verify the Dodge CoreAudio AudioServerPlugIn."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "userspace/DodgeAudioHal27"))
from build_support import Build, build_args, host_audio_include


def main():
    build = Build("DodgeAudioHal27", "audio-hal", build_args(__doc__))
    try:
        plugin = build.source / "DodgeAudioPlugIn.cpp"
        build.plugin("DodgeAudioHAL", "DodgeAudioPlugInFactory", "org.unixnu.dodge.audio",
                     "5C504AE3-9043-49B5-B638-599282E5C9AD",
                     [plugin, build.source / "DodgeAudioService.cpp"], ["CoreFoundation", "IOKit"],
                     AudioServerPlugIn_IOKitUserClients=["DodgeAudio27UserClient"])
        tests = build.host("audio", [plugin], include=host_audio_include(build))
        build.finish(tests, "Linux AudioServerPlugIn lifecycle, native PCM, controls and absent-service fallback.",
                     pcm={"sample_rate": 48000, "bits": 24, "playback_channels": 2, "capture_channels": 4},
                     device_dependencies=["DodgeAudio27 IOKit selector binding and USB-C route validation",
                                          "iPadOS AudioServerPlugIn loading and physical audio validation"])
    finally:
        build.close()


if __name__ == "__main__":
    main()
