// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <CoreFoundation/CoreFoundation.h>
struct AudioValueRange { Float64 mMinimum, mMaximum; };
struct AudioTimeStamp {
    Float64 mSampleTime;
    UInt64 mHostTime;
    Float64 mRateScalar;
    UInt64 mWordClockTime;
    uint8_t mSMPTETime[24];
    UInt32 mFlags, mReserved;
};
struct AudioStreamBasicDescription {
    Float64 mSampleRate;
    UInt32 mFormatID, mFormatFlags, mBytesPerPacket, mFramesPerPacket, mBytesPerFrame;
    UInt32 mChannelsPerFrame, mBitsPerChannel, mReserved;
};
struct AudioBuffer { UInt32 mNumberChannels, mDataByteSize; void *mData; };
struct AudioBufferList { UInt32 mNumberBuffers; AudioBuffer mBuffers[1]; };
enum : UInt32 {
    kAudioFormatLinearPCM = 'lpcm', kAudioFormatFlagIsSignedInteger = 4,
    kAudioFormatFlagIsPacked = 8, kAudioFormatFlagsNativeFloatPacked = 9
};
