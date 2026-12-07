#include "app/elevate.hpp"

#include "../diag/log.hpp"
#include "../text.hpp"

#include <windows.h>
#include <shellapi.h>

namespace karto::app {
namespace {

std::wstring executable_path() {
    std::wstring path(32768, L'\0');
    const unsigned long length = GetModuleFileNameW(nullptr, &path[0], static_cast<unsigned long>(path.size()));
    if (length == 0 || length >= path.size()) {
        return std::wstring();
    }
    path.resize(length);
    return path;
}

std::wstring quote_argument(const std::wstring& value) {
    const bool needs_quotes = value.find_first_of(L" \t") != std::wstring::npos;
    if (!needs_quotes) {
        return value;
    }
    return std::wstring(L"\"") + value + L"\"";
}

} // namespace

bool process_is_elevated() {
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == 0) {
        diag::warning(L"OpenProcessToken failed: %ls", diag::describe_last_error().c_str());
        return false;
    }

    TOKEN_ELEVATION elevation = {};
    unsigned long returned = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned);
    CloseHandle(token);

    if (!ok || returned != sizeof(elevation)) {
        diag::warning(L"GetTokenInformation(TokenElevation) failed: %ls", diag::describe_last_error().c_str());
        return false;
    }
    return elevation.TokenIsElevated != 0;
}

ElevationOutcome ensure_elevated(int argc, wchar_t** argv, bool allow_relaunch,
                                 unsigned long& elevated_exit_code) {
    elevated_exit_code = 0;

    if (process_is_elevated()) {
        diag::info(L"already running with administrator privileges.");
        return ElevationOutcome::AlreadyElevated;
    }

    if (!allow_relaunch) {
        diag::error(L"the process is not elevated and auto-elevation is disabled.");
        diag::error(L"administrator rights are required to register the bridge driver service.");
        return ElevationOutcome::Failed;
    }

    diag::info(L"not elevated; requesting elevation through ShellExecuteEx(runas).");

    const std::wstring executable = executable_path();
    if (executable.empty()) {
        diag::error(L"GetModuleFileNameW failed: %ls", diag::describe_last_error().c_str());
        return ElevationOutcome::Failed;
    }

    std::wstring parameters;
    for (int index = 1; index < argc; ++index) {
        if (argv[index] == nullptr) {
            continue;
        }
        if (!parameters.empty()) {
            parameters.push_back(L' ');
        }
        parameters.append(quote_argument(argv[index]));
    }

    SHELLEXECUTEINFOW info = {};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = L"runas";
    info.lpFile = executable.c_str();
    info.lpParameters = parameters.c_str();
    info.nShow = SW_SHOWNORMAL;

    if (ShellExecuteExW(&info) == 0) {
        const unsigned long error = GetLastError();
        if (error == ERROR_CANCELLED) {
            diag::error(L"UAC elevation was declined; the mapping cannot run without administrator rights.");
        } else {
            diag::error(L"ShellExecuteEx(runas) failed: %ls", diag::describe_last_error(error).c_str());
        }
        return ElevationOutcome::Failed;
    }

    diag::info(L"elevated instance started; this instance now waits for it to finish.");

    if (info.hProcess == nullptr) {
        diag::warning(L"no process handle was returned by ShellExecuteEx; assuming the child succeeded.");
        return ElevationOutcome::Relaunched;
    }

    const unsigned long wait_result = WaitForSingleObject(info.hProcess, 120000);
    if (wait_result == WAIT_TIMEOUT) {
        diag::warning(L"the elevated instance did not finish within 120 s; continuing anyway.");
    } else if (wait_result == WAIT_FAILED) {
        diag::warning(L"WaitForSingleObject failed: %ls", diag::describe_last_error().c_str());
    }

    unsigned long exit_code = 1;
    if (GetExitCodeProcess(info.hProcess, &exit_code) == 0) {
        diag::warning(L"GetExitCodeProcess failed: %ls", diag::describe_last_error().c_str());
        exit_code = 1;
    }
    CloseHandle(info.hProcess);
    elevated_exit_code = exit_code;
    diag::info(L"elevated instance exited with code %lu.", elevated_exit_code);

    return ElevationOutcome::Relaunched;
}

} // namespace karto::app