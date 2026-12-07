#pragma once
// Application: privilege handling.
//
// Kartographer needs administrator rights to register the bridge driver
// service, so an unelevated instance relaunches itself through the UAC and
// propagates the elevated instance's exit code. There is no way around the UAC
// prompt, and none is attempted.

#include <string>

namespace karto::app {

enum class ElevationOutcome {
    AlreadyElevated, // this process may proceed
    Relaunched,     // an elevated copy ran; this instance must exit now
    Failed          // elevation was refused or impossible
};

bool process_is_elevated();

// Attempts elevation when needed. The elevated instance's exit code is written
// to `elevated_exit_code` for the caller to propagate verbatim.
ElevationOutcome ensure_elevated(int argc, wchar_t** argv, bool allow_relaunch,
                                 unsigned long& elevated_exit_code);

} // namespace karto::app