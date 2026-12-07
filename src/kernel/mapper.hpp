#pragma once
// Kernel module: the manual map orchestration.
//
// This is the only file in the project that performs kernel operations, and it
// only ever does so through platform::BridgeDriver / platform::KernelBridge.
// Every failure path unwinds what was created: pool allocations are freed, the
// bridge service is stopped and deleted, and no half written image is left in
// kernel memory.

#include <string>

#include "../pe/image.hpp"

namespace karto::kernel {

// Runs the full map sequence against a structurally validated image:
//   allocate pool (ExAllocatePool2) -> zero -> copy sections -> base
//   relocations -> imports (ntoskrnl exports) -> section protections ->
//   instruction cache flush -> DriverEntry(DriverObject, RegistryPath).
//
// Returns true when DriverEntry returned an NTSTATUS success value. When it
// returns false, `error` names the stage that failed.
bool map_driver(const pe::Image& image, const std::wstring& bridge_driver_path, std::string& error);

} // namespace karto::kernel