#pragma once
// Kernel-side ABI mirrors.
//
// Kartographer never links against the kernel and never includes WDK headers:
// WDK km headers (ntddk.h and friends) cannot be compiled cleanly from a
// user-mode translation unit at /W4 without mass warning suppression, and the
// mapper only needs a handful of well documented, stable kernel layouts. Those
// layouts are mirrored here, field for field, with the WDK source of truth
// noted next to each one.
//
// Everything in this namespace is *data only* - no function pointers into the
// kernel are ever dereferenced from user mode.

#include <cstdint>
#include <windows.h>

namespace karto::compat {

// WDK: ntdef.h / winternl.h
using NTSTATUS = long;

// WDK: ntdef.h - _UNICODE_STRING
struct UnicodeString {
    unsigned short Length;
    unsigned short MaximumLength;
    wchar_t* Buffer;
};
using PUnicodeString = UnicodeString*;

// WDK: wdm.h - _POOL_FLAGS
constexpr std::uint64_t PoolFlagNonPaged = 0x0000000000000040ULL;        // NonPagedPool, non-executable
constexpr std::uint64_t PoolFlagNonPagedExecute = 0x0000000000000080ULL; // NonPagedPool, executable

// WDK: ntddk.h - IO_TYPE_DRIVER
constexpr short IoTypeDriver = 4;

// WDK: wdm.h - IRP_MJ_MAXIMUM_FUNCTION
constexpr unsigned int IrpMjMaximumFunction = 27;

// WDK: wdm.h - _DRIVER_OBJECT, truncated to the fields a freshly mapped driver
// entry point can legally rely on. MajorFunction is fully sized so that a
// driver iterating IRP_MJ_MAXIMUM_FUNCTION + 1 entries stays in bounds.
struct DriverObject {
    short Type;
    short Size;
    void* DeviceObject;
    unsigned long Flags;
    void* DriverStart;
    unsigned long DriverSize;
    void* DriverSection;
    void* DriverExtension;
    UnicodeString DriverName;
    PUnicodeString HardwareDatabase;
    void* FastIoDispatch;
    void* DriverInit;
    void* DriverStartIo;
    void* DriverUnload;
    void* MajorFunction[IrpMjMaximumFunction + 1];
};
using PDriverObject = DriverObject*;

// WDK: ntifs.h - _RTL_PROCESS_MODULE_INFORMATION (SystemModuleInformation, class 11)
struct SystemModuleInformation {
    void* Section;
    void* MappedBase;
    void* ImageBase;
    unsigned long ImageSize;
    unsigned long Flags;
    unsigned short LoadOrderIndex;
    unsigned short InitOrderIndex;
    unsigned short LoadCount;
    unsigned short OffsetToFileName;
    unsigned char FullPathName[256];
};
using PSystemModuleInformation = SystemModuleInformation*;

struct SystemModules {
    unsigned long NumberOfModules;
    SystemModuleInformation Modules[1];
};
using PSystemModules = SystemModules*;

} // namespace karto::compat