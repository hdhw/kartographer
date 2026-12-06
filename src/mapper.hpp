#pragma once
// Manual mapping orchestration.

#include <string>

#include "pe.hpp"

namespace karto {

// Runs the full map sequence against a validated PE image:
// allocate pool, zero it, copy sections, relocate, resolve imports, protect
// sections, flush the instruction cache and call DriverEntry(DriverObject,
// RegistryPath) inside the System process.
//
// Returns true when the image is mapped and DriverEntry returned an NTSTATUS
// success value. On failure the error string names the stage that failed.
bool map_driver(const PeImage& image, std::string& error);

} // namespace karto