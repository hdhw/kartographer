#pragma once
// Diagnostics: the logging system.
//
// One place formats every line the tool prints, so log output is consistent and
// carries the context an operator needs (stage, duration, Windows error code)
// without ever leaking image or kernel memory contents.
//
// Output modes:
//   * default     - the classic project markers: [*] [i+] [-] [!]
//   * diagnostic  - KARTO_LOG_LEVEL=DEBUG / --verbose: level tokens
//                   ([INFO] [SUCCESS] [WARN] [ERROR] [DEBUG]) plus the operation
//                   identifier, stage and elapsed time on every line.
//
// Levels map to markers as: INFO -> [*], SUCCESS -> [+], WARNING -> [!],
// ERROR -> [-], DEBUG -> [D]. The marker set is the project's long standing
// interface, the level tokens are the machine readable form used by
// diagnostics mode; both are emitted from this single implementation.

#include <cstdarg>
#include <cstdint>
#include <string>

namespace karto::diag {

enum class LogLevel {
    Debug = 0,
    Info = 1,
    Success = 2,
    Warning = 3,
    Error = 4,
};

const wchar_t* level_name(LogLevel level) noexcept;
const wchar_t* level_marker(LogLevel level) noexcept;

// Attaches to the console and generates the operation identifier. Idempotent.
void initialize(LogLevel minimum_level = LogLevel::Info);

LogLevel level();
void set_level(LogLevel level);
bool is_enabled(LogLevel level) noexcept;

// Parses "DEBUG"/"INFO"/"SUCCESS"/"WARN"/"ERROR" (case insensitive).
bool parse_level(const std::wstring& name, LogLevel& level) noexcept;

// Per-operation identifier, e.g. "Karto-20261206T041500-1234-a7f3".
const std::wstring& operation_id();

void log(LogLevel level, const wchar_t* format, ...);
void debug(const wchar_t* format, ...);
void info(const wchar_t* format, ...);
void success(const wchar_t* format, ...);
void warning(const wchar_t* format, ...);
void error(const wchar_t* format, ...);

// Unprefixed output (prompts, banners, usage text).
void plain(const wchar_t* format, ...);

// "Element not found. (error 1168)" / "STATUS_END_OF_FILE" formatting helpers.
// The no-argument overload uses the calling thread's GetLastError() value.
std::wstring describe_last_error();
std::wstring describe_last_error(unsigned long code);
std::wstring describe_ntstatus(long status);

double elapsed_ms() noexcept;

// RAII stage instrumentation: logs "entering <stage>" at INFO, then either
// "<stage> complete in 12.3 ms" at SUCCESS or "<stage> failed after 4.5 ms" at
// ERROR. A stage that is destroyed without either resolution logs a WARNING, so
// a forgotten completion is never silent.
class StageLogger {
public:
    explicit StageLogger(const char* stage);
    ~StageLogger();

    StageLogger(const StageLogger&) = delete;
    StageLogger& operator=(const StageLogger&) = delete;

    void complete();
    void failed();

private:
    bool active_ = true;
    bool resolved_ = false;
    const char* stage_ = nullptr;
    std::uint64_t start_ticks_ = 0;
};

} // namespace karto::diag