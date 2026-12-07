#pragma once
// Application configuration: command line and environment in one place.
//
// Every switch has an environment variable equivalent so the tool can be driven
// from scripts, from the Service Control Manager or by drag and drop without
// changing its behaviour.

#include <string>

#include "../diag/log.hpp"

namespace karto::app {

enum class RunMode {
    MapDriver,   // validate + map a driver image
    SelfTest,    // offline environment/PE self test, touches nothing
    ShowHelp     // print usage and exit
};

struct Configuration {
    RunMode mode = RunMode::MapDriver;

    std::wstring driver_path;
    std::wstring bridge_driver_override; // KARTO_DRIVER
    std::wstring log_level_name;

    bool assume_yes = false;      // --yes / KARTO_YES=1: skip the confirmation gate
    bool no_elevation = false;    // KARTO_NO_ELEVATE=1
    bool no_pause = false;        // KARTO_NO_PAUSE=1
    bool verbose = false;         // --verbose / KARTO_LOG_LEVEL=DEBUG
    diag::LogLevel log_level = diag::LogLevel::Info;
};

// Parses argv and the environment into a Configuration. Returns false and fills
// `error` with a human readable usage problem when the arguments are invalid.
bool parse(int argc, wchar_t** argv, Configuration& configuration, std::wstring& error);

// Multi-line help text (no Win32 dependency, so the tests can compare it).
std::wstring usage_text();

} // namespace karto::app