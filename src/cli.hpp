#pragma once
// Command line plumbing: self elevation, argument handling and path prompts.

#include <string>
#include <vector>

namespace karto {

enum class Elevation {
    AlreadyElevated, // current process has a usable high mandatory level
    Relaunched,     // an elevated copy was started; this instance must exit
    Failed          // elevation was attempted but could not be obtained
};

bool is_process_elevated();

// Relaunches this binary through ShellExecuteEx("runas") when unelevated.
// When it returns Elevation::Relaunched the elevated instance's exit code is
// written to elevated_exit_code so the caller can propagate it verbatim.
Elevation ensure_elevated(int argc, wchar_t** argv, unsigned long& elevated_exit_code);

// Resolves the driver path from argv[1], or by prompting when karto.exe was
// started without arguments (double click / run from console). Handles quoted
// paths with spaces, trims stray whitespace and rejects directories.
bool resolve_driver_path(int argc, wchar_t** argv, std::wstring& path, std::string& error);

// Keeps the console open for drag and drop launches. Returns immediately when
// stdin is redirected, or when KARTO_NO_PAUSE is set.
void hold_console();

} // namespace karto