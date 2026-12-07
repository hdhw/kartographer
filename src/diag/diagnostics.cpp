#include "diag/diagnostics.hpp"

#include "diag/log.hpp"
#include "text.hpp"

#include <windows.h>

#include <cstdio>
#include <string>

namespace karto::diag {
namespace {

using RtlGetVersionFn = long(NTAPI*)(void*);

struct RtlOsVersionInfo {
    std::uint32_t dwOSVersionInfoSize;
    std::uint32_t dwMajorVersion;
    std::uint32_t dwMinorVersion;
    std::uint32_t dwBuildNumber;
    std::uint32_t dwPlatformId;
    wchar_t szCSDVersion[128];
};

bool is_windows_10_or_11(std::uint32_t major) noexcept {
    return major == 10u;
}

} // namespace

OperatingSystem query_operating_system() {
    OperatingSystem os;

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        warning(L"ntdll.dll is not loaded in this process; the OS version cannot be determined.");
        return os;
    }

    const auto rtl_get_version = reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
    if (rtl_get_version == nullptr) {
        warning(L"ntdll!RtlGetVersion could not be resolved; the OS version cannot be determined.");
        return os;
    }

    RtlOsVersionInfo info = {};
    info.dwOSVersionInfoSize = sizeof(info);
    const long status = rtl_get_version(&info);
    if (status < 0) {
        error(L"RtlGetVersion failed with %ls.", describe_ntstatus(status).c_str());
        return os;
    }

    os.major = info.dwMajorVersion;
    os.minor = info.dwMinorVersion;
    os.build = info.dwBuildNumber & 0xFFFFu; // high nibble carries the flavour
    os.revision = 0;
    os.query_succeeded = true;

    if (os.major == 10u && os.build >= 22000u) {
        os.marketing_name = "Windows 11";
    } else if (is_windows_10_or_11(os.major)) {
        os.marketing_name = "Windows 10";
    } else if (os.major == 6u) {
        os.marketing_name = os.minor == 3u ? "Windows 8.1"
                           : os.minor == 2u ? "Windows 8"
                           : os.minor == 1u ? "Windows 7"
                                            : "Windows Vista";
    } else {
        os.marketing_name = "Windows";
    }

    return os;
}

bool supports_pool_allocator_api(const OperatingSystem& os) noexcept {
    if (!os.query_succeeded) {
        // Be permissive: the export probe in the mapper is authoritative.
        return true;
    }
    return os.major > 10u || (os.major == 10u && os.build >= 19041u);
}

std::wstring describe(const OperatingSystem& os) {
    wchar_t buffer[160] = {};
    swprintf_s(buffer,
               sizeof(buffer) / sizeof(buffer[0]),
               L"%hs %u.%u (build %u)%ls",
               os.marketing_name,
               os.major,
               os.minor,
               os.build,
               os.query_succeeded ? L"" : L" [version not detected]");
    return buffer;
}

EnvironmentReport inspect_environment() {
    EnvironmentReport report;
    report.os = query_operating_system();
    report.executable_path = query_executable_path();

    report.process_is_64bit = sizeof(void*) == 8u;

    // Elevation is reported but never assumed: the caller re-elevates.
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) != 0) {
        TOKEN_ELEVATION elevation = {};
        unsigned long returned = 0;
        if (GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned) != 0) {
            report.process_is_elevated = elevation.TokenIsElevated != 0;
        }
        CloseHandle(token);
    }

    unsigned long mode = 0;
    const HANDLE stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
    report.console_available = stdout_handle != nullptr && stdout_handle != INVALID_HANDLE_VALUE &&
                               GetConsoleMode(stdout_handle, &mode) != 0;

    report.pool_api_expected = supports_pool_allocator_api(report.os);

    std::wstring search = report.executable_path;
    for (unsigned int level = 0; level < 6; ++level) {
        const std::wstring candidate = text::join(search, L"vendor\\iqvw64e.sys");
        if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
            report.vendor_driver_present = true;
            report.vendor_driver_path = candidate;
            break;
        }
        search = text::parent_of(search);
        if (search.empty()) {
            break;
        }
    }

    return report;
}

std::wstring query_executable_path() {
    std::wstring path(32768, L'\0');
    const unsigned long length = GetModuleFileNameW(nullptr, &path[0], static_cast<unsigned long>(path.size()));
    if (length == 0 || length >= path.size()) {
        return std::wstring();
    }
    path.resize(length);
    return path;
}

std::wstring query_current_directory() {
    std::wstring directory(32768, L'\0');
    const unsigned long length =
        GetCurrentDirectoryW(static_cast<unsigned long>(directory.size()), &directory[0]);
    if (length == 0 || length >= directory.size()) {
        return std::wstring();
    }
    directory.resize(length);
    return directory;
}

unsigned int report_environment(const EnvironmentReport& report) {
    unsigned int blocking = 0;

    info(L"host: %ls", describe(report.os).c_str());
    info(L"process: %hs, %hs", report.process_is_64bit ? "x64" : "x86",
         report.process_is_elevated ? "elevated (administrator)" : "not elevated");

    if (!report.process_is_64bit) {
        error(L"karto.exe must run as an x64 process; kernel driver images are AMD64 only.");
        ++blocking;
    }

    if (!report.pool_api_expected) {
        warning(L"ExAllocatePool2 is unavailable before Windows 10 version 2004 (build 19041).");
        warning(L"On this host the pool allocation stage will fail during export resolution.");
        ++blocking;
    }

    if (report.vendor_driver_present) {
        info(L"bridge driver: %ls", report.vendor_driver_path.c_str());
    } else {
        error(L"the vendored bridge driver vendor/iqvw64e.sys was not found next to karto.exe.");
        error(L"keep the vendor/ folder beside the executable; see README.md.");
        ++blocking;
    }

    if (!report.process_is_elevated) {
        warning(L"the process is not elevated; a mapping run would fail at the service registration stage.");
    }

    info(L"logging: level %ls%s", level_name(level()),
         level() >= LogLevel::Debug ? L" (diagnostic mode, operation id in every line)" : L"");

    return blocking;
}

} // namespace karto::diag