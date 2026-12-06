#include "log.hpp"

#include <windows.h>

#include <cstdarg>
#include <cwchar>
#include <iostream>
#include <string>

namespace karto {
namespace {

const wchar_t kPrefixStep[] = L"[*] ";
const wchar_t kPrefixOk[] = L"[+] ";
const wchar_t kPrefixErr[] = L"[-] ";
const wchar_t kPrefixWarn[] = L"[!] ";

HANDLE g_console = nullptr;
bool g_console_ready = false;

unsigned short to_win_attributes(ConsoleColor color) {
    return static_cast<unsigned short>(color);
}

void console_write(const wchar_t* text, unsigned long length) {
    if (g_console_ready) {
        WriteConsoleW(g_console, text, length, nullptr, nullptr);
    } else {
        // Redirected output: std::wcout handles the locale conversion.
        std::wstring chunk(text, static_cast<size_t>(length));
        std::wcout << chunk;
        std::wcout.flush();
    }
}

void emit(ConsoleColor color, const wchar_t* prefix, const wchar_t* message) {
    if (g_console_ready) {
        SetConsoleTextAttribute(g_console, to_win_attributes(color));
        console_write(prefix, static_cast<unsigned long>(wcslen(prefix)));
        SetConsoleTextAttribute(g_console, to_win_attributes(ConsoleColor::Default));
        console_write(message, static_cast<unsigned long>(wcslen(message)));
        console_write(L"\r\n", 2);
    } else {
        console_write(prefix, static_cast<unsigned long>(wcslen(prefix)));
        console_write(message, static_cast<unsigned long>(wcslen(message)));
        console_write(L"\n", 1);
    }
}

void log_impl(ConsoleColor color, const wchar_t* prefix, const wchar_t* format, va_list arguments) {
    if (format == nullptr) {
        return;
    }

    wchar_t stack_buffer[512];
    const size_t stack_capacity = sizeof(stack_buffer) / sizeof(stack_buffer[0]);
    std::wstring message;

    va_list first_pass;
    va_copy(first_pass, arguments);
    const int written = _vsnwprintf_s(stack_buffer, stack_capacity, stack_capacity - 1, format, first_pass);
    va_end(first_pass);

    if (written >= 0) {
        message.assign(stack_buffer, static_cast<size_t>(written));
    } else {
        // Message longer than the scratch buffer: retry with a heap buffer.
        std::wstring heap_buffer(2048, L'\0');
        va_list second_pass;
        va_copy(second_pass, arguments);
        const int heap_written = _vsnwprintf_s(&heap_buffer[0],
                                               heap_buffer.size() + 1,
                                               heap_buffer.size(),
                                               format,
                                               second_pass);
        va_end(second_pass);
        if (heap_written >= 0) {
            message.assign(heap_buffer, 0, static_cast<size_t>(heap_written));
        } else {
            message = L"<log message could not be formatted>";
        }
    }

    emit(color, prefix, message.c_str());
}

} // namespace

void log_init() {
    g_console = GetStdHandle(STD_OUTPUT_HANDLE);
    unsigned long mode = 0;
    g_console_ready = (g_console != nullptr && g_console != INVALID_HANDLE_VALUE &&
                       GetConsoleMode(g_console, &mode) != 0);
    if (g_console_ready) {
        SetConsoleTitleW(L"Kartographer - kernel driver manual mapper");
    }
}

void log_step(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    log_impl(ConsoleColor::Step, kPrefixStep, format, arguments);
    va_end(arguments);
}

void log_ok(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    log_impl(ConsoleColor::Ok, kPrefixOk, format, arguments);
    va_end(arguments);
}

void log_err(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    log_impl(ConsoleColor::Fail, kPrefixErr, format, arguments);
    va_end(arguments);
}

void log_warn(const wchar_t* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    log_impl(ConsoleColor::Warn, kPrefixWarn, format, arguments);
    va_end(arguments);
}

void log_plain(const wchar_t* format, ...) {
    if (format == nullptr) {
        return;
    }

    wchar_t buffer[1024];
    const size_t capacity = sizeof(buffer) / sizeof(buffer[0]);
    va_list arguments;
    va_start(arguments, format);
    const int written = _vsnwprintf_s(buffer, capacity, capacity - 1, format, arguments);
    va_end(arguments);
    if (written < 0) {
        return;
    }

    const size_t length = static_cast<size_t>(written);
    buffer[length] = L'\0';
    console_write(buffer, static_cast<unsigned long>(length));
    if (!g_console_ready) {
        console_write(L"\n", 1);
    }
}

} // namespace karto