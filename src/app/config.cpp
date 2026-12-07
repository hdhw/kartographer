#include "app/config.hpp"

#include "../diag/log.hpp"
#include "../text.hpp"

#include <windows.h>

#include <string>

namespace karto::app {
namespace {

bool environment_variable_set(const wchar_t* name) {
    wchar_t value[16] = {};
    return GetEnvironmentVariableW(name, value, 16) != 0;
}

std::wstring environment_value(const wchar_t* name, std::size_t capacity = 32768) {
    std::wstring value(capacity, L'\0');
    const unsigned long length = GetEnvironmentVariableW(name, &value[0], static_cast<unsigned long>(value.size()));
    if (length == 0 || length >= value.size()) {
        return std::wstring();
    }
    value.resize(length);
    return value;
}

bool matches_flag(const wchar_t* argument, const wchar_t* long_name, const wchar_t* short_name) {
    if (short_name != nullptr && wcscmp(argument, short_name) == 0) {
        return true;
    }
    return long_name != nullptr && wcscmp(argument, long_name) == 0;
}

} // namespace

bool parse(int argc, wchar_t** argv, Configuration& configuration, std::wstring& error) {
    const std::wstring environment_log_level = environment_value(L"KARTO_LOG_LEVEL", 64);
    const std::wstring environment_driver = environment_value(L"KARTO_DRIVER");
    const bool environment_yes = environment_variable_set(L"KARTO_YES");
    const bool environment_no_elevation = environment_variable_set(L"KARTO_NO_ELEVATE");
    const bool environment_no_pause = environment_variable_set(L"KARTO_NO_PAUSE");

    int positional_count = 0;
    for (int index = 1; index < argc; ++index) {
        const wchar_t* argument = argv[index];
        if (argument == nullptr) {
            continue;
        }

        if (argument[0] == L'-' && argument[1] == L'-') {
            if (matches_flag(argument, L"--help", nullptr)) {
                configuration.mode = RunMode::ShowHelp;
                return true;
            }
            if (matches_flag(argument, L"--self-test", L"--diagnose")) {
                configuration.mode = RunMode::SelfTest;
                continue;
            }
            if (matches_flag(argument, L"--yes", nullptr)) {
                configuration.assume_yes = true;
                continue;
            }
            if (matches_flag(argument, L"--verbose", nullptr)) {
                configuration.verbose = true;
                configuration.log_level = diag::LogLevel::Debug;
                continue;
            }
            if (matches_flag(argument, L"--no-elevate", nullptr)) {
                configuration.no_elevation = true;
                continue;
            }
            if (matches_flag(argument, L"--no-pause", nullptr)) {
                configuration.no_pause = true;
                continue;
            }
            error = std::wstring(L"unknown option ") + argument;
            return false;
        }

        if (argument[0] == L'-' && argument[1] != L'\0' && argument[1] != L'-') {
            // Single dash short options: -v, -h.
            if (matches_flag(argument, nullptr, L"-v")) {
                configuration.verbose = true;
                configuration.log_level = diag::LogLevel::Debug;
                continue;
            }
            if (matches_flag(argument, nullptr, L"-h")) {
                configuration.mode = RunMode::ShowHelp;
                return true;
            }
            error = std::wstring(L"unknown option ") + argument;
            return false;
        }

        ++positional_count;
        if (positional_count == 1) {
            configuration.driver_path = text::strip_quotes(argument);
        } else {
            diag::warning(L"extra argument %ls ignored; batch mapping is not supported (use the first path only).",
                          argument);
        }
    }

    if (configuration.driver_path.empty() && !environment_driver.empty()) {
        configuration.driver_path = text::strip_quotes(environment_driver);
    }

    if (environment_yes) {
        configuration.assume_yes = true;
    }
    if (environment_no_elevation) {
        configuration.no_elevation = true;
    }
    if (environment_no_pause) {
        configuration.no_pause = true;
    }
    if (!environment_log_level.empty()) {
        diag::LogLevel parsed = diag::LogLevel::Info;
        if (diag::parse_level(environment_log_level, parsed)) {
            configuration.log_level = parsed;
            configuration.log_level_name = environment_log_level;
            configuration.verbose = parsed >= diag::LogLevel::Debug;
        } else {
            error = std::wstring(L"KARTO_LOG_LEVEL must be one of DEBUG, INFO, SUCCESS, WARN or ERROR (got ") +
                     environment_log_level + L")";
            return false;
        }
    }

    if (configuration.mode == RunMode::MapDriver && configuration.driver_path.empty()) {
        error = L"no driver path was supplied";
        return false;
    }

    return true;
}

std::wstring usage_text() {
    return
        L"Kartographer - manual kernel driver mapper for Windows x64\n"
        L"\n"
        L"Usage:\n"
        L"  karto.exe <driver.sys> [options]\n"
        L"  karto.exe --self-test\n"
        L"  karto.exe --help\n"
        L"\n"
        L"Options:\n"
        L"  --yes            Skip the confirmation gate before privileged work\n"
        L"  --verbose, -v    Diagnostic logging: level tokens, operation id, timings\n"
        L"  --no-elevate     Never relaunch elevated (fails cleanly when unelevated)\n"
        L"  --no-pause       Do not wait for Enter before closing the console\n"
        L"  --self-test      Offline environment and PE validation checks\n"
        L"  --help, -h       Show this text\n"
        L"\n"
        L"Environment:\n"
        L"  KARTO_YES=1            Same as --yes\n"
        L"  KARTO_NO_ELEVATE=1     Same as --no-elevate\n"
        L"  KARTO_NO_PAUSE=1       Same as --no-pause\n"
        L"  KARTO_LOG_LEVEL=DEBUG  Same as --verbose (also INFO/SUCCESS/WARN/ERROR)\n"
        L"  KARTO_DRIVER=<path>    Bridge driver to use instead of vendor/iqvw64e.sys\n"
        L"\n"
        L"Drag and drop a .sys onto karto.exe to fill the path automatically.\n";
}

} // namespace karto::app