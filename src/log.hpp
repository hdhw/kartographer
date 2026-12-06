#pragma once
// Kartographer console logging.
//
// Fixed output vocabulary used across the whole tool:
//   [*] step, [+] success, [-] failure, [!] warning.
// Colours are applied with SetConsoleTextAttribute when stdout is a real
// console, and dropped (plain text) when output is redirected to a file/pipe.

namespace karto {

// Word attributes are plain FOREGROUND_* combinations from the Win32 API.
enum class ConsoleColor : unsigned short {
    Default = 0x0007, // light grey
    Step = 0x000B,    // cyan
    Ok = 0x000A,      // green
    Fail = 0x000C,    // red
    Warn = 0x000E     // yellow
};

// Prepares console output. Safe to call exactly once at startup.
void log_init();

// Prefix aware output primitives.
void log_step(const wchar_t* format, ...);
void log_ok(const wchar_t* format, ...);
void log_err(const wchar_t* format, ...);
void log_warn(const wchar_t* format, ...);

// Unprefixed output, used for the interactive prompt and the final pause.
void log_plain(const wchar_t* format, ...);

} // namespace karto