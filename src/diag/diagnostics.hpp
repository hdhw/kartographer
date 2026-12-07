#pragma once
// Diagnostics: environment and compatibility reporting.
//
// The mapper depends on undocumented-by-design details of the platform
// (ntoskrnl export set, kernel addresses, pool allocator behaviour). This
// module reports what the host actually provides so failures are explained
// instead of guessed at.

#include <cstdint>
#include <string>

namespace karto::diag {

struct OperatingSystem {
    std::uint32_t major = 0;
    std::uint32_t minor = 0;
    std::uint32_t build = 0;
    std::uint32_t revision = 0;
    const char* marketing_name = "unknown Windows";
    bool query_succeeded = false;
};

// RtlGetVersion is unaffected by the manifest-version shims that break
// GetVersionEx, so it is the only supported query here.
OperatingSystem query_operating_system();

// ExAllocatePool2 (the allocator the mapper uses) only exists from Windows 10
// version 2004 / build 19041 onwards.
bool supports_pool_allocator_api(const OperatingSystem& os) noexcept;

// "Windows 11 (26200)" for log lines.
std::wstring describe(const OperatingSystem& os);

struct EnvironmentReport {
    OperatingSystem os;
    bool process_is_64bit = false;
    bool process_is_elevated = false;
    bool console_available = false;
    bool vendor_driver_present = false;
    bool pool_api_expected = false;
    std::wstring vendor_driver_path;
    std::wstring executable_path;
};

// Everything the "self-test" mode needs to know about the host. Pure
// information gathering: no driver is loaded and no kernel memory is touched.
EnvironmentReport inspect_environment();

// Prints the report at INFO level and returns the number of blocking problems
// (0 when the host can run a mapping session).
unsigned int report_environment(const EnvironmentReport& report);

// Full path of the running executable.
std::wstring query_executable_path();

// Full path of the current working directory.
std::wstring query_current_directory();

} // namespace karto::diag