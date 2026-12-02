// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <cstdint>
#include <cstring>
#include <sys/types.h>

#define CF_ASSUME_NONNULL_BEGIN
#define CF_ASSUME_NONNULL_END
#define API_AVAILABLE(...)
#define API_UNAVAILABLE(...)
#define API_DEPRECATED_WITH_REPLACEMENT(...)
#define CF_ENUM_CHOOSE(_1, _2, NAME, ...) NAME
#define CF_ENUM_ANON(type) enum : type
#define CF_ENUM_NAMED(type, name) type name; enum : type
#define CF_ENUM(...) CF_ENUM_CHOOSE(__VA_ARGS__, CF_ENUM_NAMED, CF_ENUM_ANON)(__VA_ARGS__)
#define CA_REALTIME_API
#define STDMETHODCALLTYPE

using UInt8 = uint8_t;
using UInt32 = uint32_t;
using UInt64 = uint64_t;
using Float32 = float;
using Float64 = double;
using Boolean = unsigned char;
using OSStatus = int32_t;
using ULONG = uint32_t;
using HRESULT = int32_t;
using LPVOID = void *;
using CFAllocatorRef = const void *;
using CFPropertyListRef = const void *;
using CFDictionaryRef = const void *;
using CFStringRef = const char *;
using CFBooleanRef = const bool *;
inline constexpr bool hostTrue = true, hostFalse = false;
inline constexpr CFBooleanRef kCFBooleanTrue = &hostTrue, kCFBooleanFalse = &hostFalse;
struct CFUUIDBytes { uint8_t bytes[16]; };
using CFUUIDRef = const CFUUIDBytes *;
using REFIID = CFUUIDBytes;
constexpr HRESULT S_OK = 0, E_NOINTERFACE = -2147467262, E_POINTER = -2147467261;
#define CFSTR(value) (value)
inline Boolean CFEqual(CFStringRef a, CFStringRef b) { return !std::strcmp(a, b); }
inline CFUUIDBytes CFUUIDGetUUIDBytes(CFUUIDRef uuid) { return *uuid; }
template <typename... Octets>
CFUUIDRef CFUUIDGetConstantUUIDWithBytes(CFAllocatorRef, Octets... octets)
{
    static thread_local CFUUIDBytes uuid;
    uuid = {{static_cast<uint8_t>(octets)...}};
    return &uuid;
}
inline const CFUUIDBytes hostIUnknown{{0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46}};
#define IUnknownUUID (&hostIUnknown)
