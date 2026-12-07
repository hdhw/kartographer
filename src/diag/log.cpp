#include "diag/log.hpp"

#include "../text.hpp"

#include <windows.h>

#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

namespace karto::diag {
namespace {

const wchar_t kMarkerDebug[] = L"[DEBUG] ";
const wchar_t kMarkerInfo[] = L"[*] ";
const wchar_t kMarkerSuccess[] = L"[+] ";
const wchar_t kMarkerWarning[] = L"[!] ";
const wchar_t kMarkerError[] = L"[-] ";

// Plain FOREGROUND_* combinations from the Win32 API.
constexpr unsigned short kColorDefault = 0x0007;
constexpr unsigned short kColorInfo = 0x000B;    // cyan
constexpr unsigned short kColorSuccess = 0x000A; // green
constexpr unsigned short kColorWarning = 0x000E; // yellow
constexpr unsigned short kColorError = 0x000C;   // red
constexpr unsigned short kColorDebug = 0x0008;   // dark grey

HANDLE g_console = nullptr;
bool g_console_ready = false;
LogLevel g_level = LogLevel::Info;
std::wstring g_operation_id;
bool g_operation_id_generated = false;
std::uint64_t g_start_ticks = 0;

std::uint64_t now_ticks() {
    LARGE_INTEGER counter = {};
    QueryPerformanceCounter(&counter);
    return static_cast<std::uint64_t>(counter.QuadPart);
}

double ticks_to_ms(std::uint64_t ticks) noexcept {
    if (ticks == 0) {
        return 0.0;
    }
    LARGE_INTEGER frequency = {};
    if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart == 0) {
        return 0.0;
    }
    return (static_cast<double>(ticks) * 1000.0) / static_cast<double>(frequency.QuadPart);
}

unsigned short color_of(LogLevel level) noexcept {
    switch (level) {
    case LogLevel::Debug:
        return kColorDebug;
    case LogLevel::Info:
        return kColorInfo;
    case LogLevel::Success:
        return kColorSuccess;
    case LogLevel::Warning:
        return kColorWarning;
    case LogLevel::Error:
    default:
        return kColorError;
    }
}

void console_write(const wchar_t* text, size_t length) {
    if (length == 0) {
        return;
    }
    if (g_console_ready) {
        WriteConsoleW(g_console, text, static_cast<unsigned long>(length), nullptr, nullptr);
    } else {
        // Redirected output (pipe or file): narrow UTF-8 is the only encoding
        // that survives both, so convert before writing.
        const std::string narrow = text::to_utf8(std::wstring(text, length));
        std::fwrite(narrow.data(), 1, narrow.size(), stdout);
        std::fflush(stdout);
    }
}

void emit(LogLevel level, const wchar_t* marker, const std::wstring& message) {
    if (g_console_ready) {
        SetConsoleTextAttribute(g_console, color_of(level));
        console_write(marker, wcslen(marker));
        SetConsoleTextAttribute(g_console, kColorDefault);
        console_write(message.c_str(), message.size());
        console_write(L"\r\n", 2);
        SetConsoleTextAttribute(g_console, kColorDefault);
        return;
    }

    console_write(marker, wcslen(marker));
    console_write(message.c_str(), message.size());
    console_write(L"\n", 1);
}

// Format helpers -----------------------------------------------------------
std::wstring vformat(const wchar_t* format, va_list arguments);

void emit_level(LogLevel level, const wchar_t* format, va_list arguments) {
    if (!is_enabled(level)) {
        return;
    }

    const std::wstring message = vformat(format, arguments);

    // Diagnostic mode adds the level token, operation identifier and (via the
    // stage logger) the stage and elapsed time to every line.
    if (g_level >= LogLevel::Debug) {
        std::wstring decorated = L"[";
        decorated.append(level_name(level));
        decorated.append(L"] op=");
        decorated.append(operation_id());
        decorated.append(L" ");
        decorated.append(message);
        emit(level, level_marker(level), decorated);
        return;
    }

    emit(level, level_marker(level), message);
}

std::wstring vformat(const wchar_t* format, va_list arguments) {
    wchar_t stack_buffer[512];
    const size_t stack_capacity = sizeof(stack_buffer) / sizeof(stack_buffer[0]);

    va_list first_pass;
    va_copy(first_pass, arguments);
    const int written = _vsnwprintf_s(stack_buffer, stack_capacity, stack_capacity - 1, format, first_pass);
    va_end(first_pass);

    if (written >= 0) {
        return std::wstring(stack_buffer, static_cast<size_t>(written));
    }

    std::vector<wchar_t> heap_buffer(4096, L'\0');
    va_list second_pass;
    va_copy(second_pass, arguments);
    const int heap_written = _vsnwprintf_s(heap_buffer.data(), heap_buffer.size(), heap_buffer.size() - 1, format,
                                           second_pass);
    va_end(second_pass);

    if (heap_written >= 0) {
        return std::wstring(heap_buffer.data(), static_cast<size_t>(heap_written));
    }
    return L"<log message could not be formatted>";
}

} // namespace

const wchar_t* level_name(LogLevel level) noexcept {
    switch (level) {
    case LogLevel::Debug:
        return L"DEBUG";
    case LogLevel::Info:
        return L"INFO";
    case LogLevel::Success:
        return L"SUCCESS";
    case LogLevel::Warning:
        return L"WARN";
    case LogLevel::Error:
        return L"ERROR";
    }
    return L"INFO";
}

const wchar_t* level_marker(LogLevel level) noexcept {
    switch (level) {
    case LogLevel::Debug:
        return kMarkerDebug;
    case LogLevel::Info:
        return kMarkerInfo;
    case LogLevel::Success:
        return kMarkerSuccess;
    case LogLevel::Warning:
        return kMarkerWarning;
    case LogLevel::Error:
        return kMarkerError;
    }
    return kMarkerInfo;
}

void initialize(LogLevel minimum_level) {
    g_console = GetStdHandle(STD_OUTPUT_HANDLE);
    unsigned long mode = 0;
    g_console_ready = (g_console != nullptr && g_console != INVALID_HANDLE_VALUE && GetConsoleMode(g_console, &mode) != 0);
    g_level = minimum_level;

    if (g_start_ticks == 0) {
        g_start_ticks = now_ticks();
    }

    if (g_console_ready) {
        SetConsoleTitleW(L"Kartographer - kernel driver mapper");
    }
}

LogLevel level() {
    return g_level;
}

void set_level(LogLevel level) {
    g_level = level;
}

bool is_enabled(LogLevel level) noexcept {
    return static_cast<int>(level) >= static_cast<int>(g_level);
}

bool parse_level(const std::wstring& name, LogLevel& level) noexcept {
    std::wstring lowered = name;
    for (auto& character : lowered) {
        character = static_cast<wchar_t>((character >= L'A' && character <= L'Z') ? character + 32 : character);
    }

    if (lowered == L"debug") {
        level = LogLevel::Debug;
        return true;
    }
    if (lowered == L"info") {
        level = LogLevel::Info;
        return true;
    }
    if (lowered == L"success") {
        level = LogLevel::Success;
        return true;
    }
    if (lowered == L"warn" || lowered == L"warning") {
        level = LogLevel::Warning;
        return true;
    }
    if (lowered == L"error") {
        level = LogLevel::Error;
        return true;
    }
    return false;
}

const std::wstring& operation_id() {
    if (!g_operation_id_generated) {
        SYSTEMTIME utc = {};
        GetSystemTime(&utc);
        wchar_t random[8] = {};
        wchar_t stamp[128] = {};
        swprintf_s(stamp,
                   sizeof(stamp) / sizeof(stamp[0]),
                   L"Karto-%04u%02u%02uT%02u%02u%02u-%lu-",
                   utc.wYear,
                   utc.wMonth,
                   utc.wDay,
                   utc.wHour,
                   utc.wMinute,
                   utc.wSecond,
                   GetCurrentProcessId());
        g_operation_id.assign(stamp);
        g_operation_id.append(4, L'0');
        // Deterministic-enough suffix without any extra dependency.
        const std::uint64_t ticks = now_ticks();
        for (int index = 0; index < 4; ++index) {
            const wchar_t glyphs[] = L"0123456789abcdef";
            random[index] = glyphs[(ticks >> (index * 4)) & 0xF];
        }
        random[4] = L'\0';
        g_operation_id.append(random);
        g_operation_id_generated = true;
    }
    return g_operation_id;
}

void log(LogLevel level, const wchar_t* format, ...) {
    if (!is_enabled(level)) {
        return;
    }

    va_list arguments;
    va_start(arguments, format);
    emit_level(level, format, arguments);
    va_end(arguments);
}

void debug(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    emit_level(LogLevel::Debug, format, arguments);
    va_end(arguments);
}

void info(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    emit_level(LogLevel::Info, format, arguments);
    va_end(arguments);
}

void success(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    emit_level(LogLevel::Success, format, arguments);
    va_end(arguments);
}

void warning(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    emit_level(LogLevel::Warning, format, arguments);
    va_end(arguments);
}

void error(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    emit_level(LogLevel::Error, format, arguments);
    va_end(arguments);
}

void plain(const wchar_t* format, ...) {
    if (format == nullptr) {
        return;
    }

    va_list arguments;
    va_start(arguments, format);
    const std::wstring message = vformat(format, arguments);
    va_end(arguments);

    console_write(message.c_str(), message.size());
    if (!g_console_ready) {
        console_write(L"\n", 1);
    }
}

std::wstring describe_last_error() {
    return describe_last_error(GetLastError());
}

std::wstring describe_last_error(unsigned long code) {
    wchar_t* buffer = nullptr;
    const unsigned long flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK;
    const unsigned long written = FormatMessageW(flags, nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                                 reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring message;
    if (written != 0 && buffer != nullptr) {
        message.assign(buffer, written);
        LocalFree(buffer);
        while (!message.empty() && (message.back() == L'\r' || message.back() == L'\n' || message.back() == L' ')) {
            message.pop_back();
        }
    } else {
        message = L"unknown error";
    }

    wchar_t combined[512] = {};
    swprintf_s(combined, sizeof(combined) / sizeof(combined[0]), L"%ls (error %lu)", message.c_str(), code);
    return combined;
}

std::wstring describe_ntstatus(long status) {
    wchar_t combined[256] = {};
    swprintf_s(combined, sizeof(combined) / sizeof(combined[0]), L"NTSTATUS 0x%08lX%s", status,
               status == 0 ? L" (STATUS_SUCCESS)" : L"");
    return combined;
}

double elapsed_ms() noexcept {
    const std::uint64_t ticks = now_ticks();
    return ticks_to_ms(ticks > g_start_ticks ? ticks - g_start_ticks : 0);
}

StageLogger::StageLogger(const char* stage)
    : stage_(stage), start_ticks_(now_ticks()) {
    info(L"stage started: %hs", stage_ != nullptr ? stage_ : "<unnamed>");
}

StageLogger::~StageLogger() {
    if (active_ && !resolved_) {
        warning(L"stage left without a completion report: %hs (%.2f ms)", stage_ != nullptr ? stage_ : "<unnamed>",
                ticks_to_ms(now_ticks() - start_ticks_));
    }
}

void StageLogger::complete() {
    if (!active_) {
        return;
    }
    resolved_ = true;
    active_ = false;
    success(L"stage complete: %hs (%.2f ms)", stage_ != nullptr ? stage_ : "<unnamed>",
            ticks_to_ms(now_ticks() - start_ticks_));
}

void StageLogger::failed() {
    if (!active_) {
        return;
    }
    resolved_ = true;
    active_ = false;
    error(L"stage failed: %hs (%.2f ms)", stage_ != nullptr ? stage_ : "<unnamed>",
          ticks_to_ms(now_ticks() - start_ticks_));
}

} // namespace karto::diag