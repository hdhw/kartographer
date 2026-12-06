#include "cli.hpp"

#include "log.hpp"
#include "text.hpp"

#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <cwchar>
#include <iostream>
#include <string>
#include <vector>

namespace karto {
namespace {

const wchar_t kNoElevateVariable[] = L"KARTO_NO_ELEVATE";
const wchar_t kNoPauseVariable[] = L"KARTO_NO_PAUSE";

bool environment_variable_set(const wchar_t* name) {
    wchar_t value[16] = {};
    return GetEnvironmentVariableW(name, value, 16) != 0;
}

std::wstring strip_quotes(const std::wstring& value) {
    std::wstring result = value;
    while (!result.empty() && (result.back() == L'\r' || result.back() == L'\n')) {
        result.pop_back();
    }
    while (!result.empty() && (result.front() == L' ' || result.front() == L'\t')) {
        result.erase(result.begin());
    }
    while (!result.empty() && (result.back() == L' ' || result.back() == L'\t')) {
        result.pop_back();
    }
    if (result.size() >= 2 && result.front() == L'"' && result.back() == L'"') {
        result.erase(result.begin());
        result.pop_back();
    }
    return result;
}

std::wstring quote_argument(const std::wstring& value) {
    const bool needs_quotes = value.find(L' ') != std::wstring::npos ||
                              value.find(L'\t') != std::wstring::npos;
    if (!needs_quotes) {
        return value;
    }
    return std::wstring(L"\"") + value + L"\"";
}

std::wstring executable_path() {
    std::wstring path(32768, L'\0');
    const unsigned long length = GetModuleFileNameW(nullptr, &path[0], static_cast<unsigned long>(path.size()));
    path.resize(length == 0 ? 0 : length);
    return path;
}

void log_c_string_error(const std::string& message) {
    log_err(L"%ls", to_wide(message).c_str());
}

} // namespace

bool is_process_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }

    TOKEN_ELEVATION elevation = {};
    unsigned long returned = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned);
    CloseHandle(token);

    if (!ok || returned != sizeof(elevation)) {
        return false;
    }
    return elevation.TokenIsElevated != 0;
}

Elevation ensure_elevated(int argc, wchar_t** argv, unsigned long& elevated_exit_code) {
    elevated_exit_code = 0;

    if (environment_variable_set(kNoElevateVariable)) {
        log_warn(L"Auto-elevation is disabled by %s=1; continuing unelevated.", kNoElevateVariable);
        return Elevation::AlreadyElevated;
    }

    if (is_process_elevated()) {
        log_step(L"Process already runs with administrator privileges.");
        return Elevation::AlreadyElevated;
    }

    log_step(L"Process is not elevated, requesting elevation through ShellExecuteEx(runas).");

    const std::wstring executable = executable_path();
    if (executable.empty()) {
        log_err(L"GetModuleFileNameW failed (%lu); cannot relaunch elevated.", GetLastError());
        return Elevation::Failed;
    }

    std::wstring parameters;
    for (int index = 1; index < argc; ++index) {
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

    if (!ShellExecuteExW(&info)) {
        const unsigned long error = GetLastError();
        if (error == ERROR_CANCELLED) {
            log_err(L"UAC elevation was declined; mapping a kernel driver requires administrator rights.");
        } else {
            log_err(L"ShellExecuteEx(runas) failed with error %lu; mapping a kernel driver requires administrator rights.",
                    error);
        }
        return Elevation::Failed;
    }

    log_step(L"Elevated instance started, waiting for it to finish...");

    if (info.hProcess != nullptr) {
        WaitForSingleObject(info.hProcess, INFINITE);
        unsigned long exit_code = 1;
        GetExitCodeProcess(info.hProcess, &exit_code);
        CloseHandle(info.hProcess);
        elevated_exit_code = exit_code;
        log_step(L"Elevated instance exited with code %lu.", elevated_exit_code);
    }

    return Elevation::Relaunched;
}

bool resolve_driver_path(int argc, wchar_t** argv, std::wstring& path, std::string& error) {
    std::wstring candidate;

    if (argc > 1) {
        if (argc > 2) {
            log_warn(L"%d arguments were supplied; batch mapping is not supported, using the first one only.",
                     argc - 1);
        }
        candidate = strip_quotes(argv[1]);
    } else {
        log_step(L"No argument supplied. Drag and drop a .sys onto karto.exe to fill this automatically.");
        log_plain(L"[?] Path to the kernel driver to map: ");

        std::wstring typed;
        if (!std::getline(std::wcin, typed)) {
            error = "no path was supplied and no console input is available";
            log_c_string_error(error);
            return false;
        }
        candidate = strip_quotes(typed);
    }

    if (candidate.empty()) {
        error = "the supplied driver path is empty";
        log_c_string_error(error);
        return false;
    }

    const unsigned long attributes = GetFileAttributesW(candidate.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        error = "the supplied driver path does not exist";
        log_err(L"Cannot access %ls (error %lu).", candidate.c_str(), GetLastError());
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        error = "the supplied path is a directory, not a driver image";
        log_err(L"%ls is a directory; a .sys image file is required.", candidate.c_str());
        return false;
    }

    std::wstring extension;
    const size_t separator = candidate.find_last_of(L".\\/");
    if (separator != std::wstring::npos && candidate[separator] == L'.') {
        extension.assign(candidate, separator + 1, std::wstring::npos);
        std::transform(extension.begin(), extension.end(), extension.begin(), ::towlower);
    }
    if (extension != L"sys") {
        log_warn(L"%ls does not end in .sys; the image is still validated as a PE.", candidate.c_str());
    }

    path = candidate;
    log_ok(L"Using driver image %ls.", path.c_str());
    return true;
}

void hold_console() {
    if (environment_variable_set(kNoPauseVariable)) {
        return;
    }

    const HANDLE stdin_handle = GetStdHandle(STD_INPUT_HANDLE);
    unsigned long mode = 0;
    if (stdin_handle == nullptr || stdin_handle == INVALID_HANDLE_VALUE ||
        GetConsoleMode(stdin_handle, &mode) == 0) {
        return; // redirected or piped input: never block
    }

    log_plain(L"Press Enter to close this window...");
    std::wstring ignored;
    std::getline(std::wcin, ignored);
}

} // namespace karto