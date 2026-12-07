#include "app/application.hpp"

#include "../diag/diagnostics.hpp"
#include "../diag/log.hpp"
#include "../kernel/mapper.hpp"
#include "../pe/image.hpp"
#include "../pe/validate.hpp"
#include "../selftest/selftest.hpp"
#include "../text.hpp"
#include "app/config.hpp"
#include "app/elevate.hpp"

#include <windows.h>

#include <iostream>
#include <string>

namespace karto::app {
namespace {

const wchar_t kBanner[] =
    L"Kartographer - a minimal C++ kernel driver mapper for Windows x64.\n"
    L"It manually maps a .sys into non-paged pool instead of registering it through the Service Control Manager.\n";

void print_banner() {
    diag::plain(L"%ls", kBanner);
    diag::info(L"operation %ls started at log level %ls.", diag::operation_id().c_str(),
               diag::level_name(diag::level()));
}

bool prompt_for_path(std::wstring& path) {
    diag::info(L"no argument supplied. Drag and drop a .sys onto karto.exe to fill this automatically.");
    diag::plain(L"[?] Path to the kernel driver to map: ");

    std::wstring typed;
    if (!std::getline(std::wcin, typed)) {
        diag::error(L"no path was supplied and no console input is available.");
        return false;
    }

    path = text::strip_quotes(typed);
    if (path.empty()) {
        diag::error(L"the supplied driver path is empty.");
        return false;
    }
    return true;
}

bool resolve_path(const Configuration& configuration, std::wstring& path) {
    if (!configuration.driver_path.empty()) {
        path = configuration.driver_path;
        diag::success(L"using driver image %ls.", path.c_str());
        return true;
    }
    return prompt_for_path(path);
}

// Fail-safe gate: mapping executes kernel code on this machine, so it needs an
// explicit confirmation unless --yes (or KARTO_YES=1) was supplied.
bool confirm_privileged_action(const std::wstring& path) {
    diag::info(L"about to map %ls into kernel memory and call its DriverEntry.", path.c_str());

    const HANDLE stdin_handle = GetStdHandle(STD_INPUT_HANDLE);
    unsigned long mode = 0;
    if (stdin_handle == nullptr || stdin_handle == INVALID_HANDLE_VALUE ||
        GetConsoleMode(stdin_handle, &mode) == 0) {
        diag::error(L"stdin is not an interactive console, so the confirmation prompt cannot be shown.");
        diag::error(L"re-run with --yes (or KARTO_YES=1) to allow privileged work from a script.");
        return false;
    }

    diag::plain(L"[?] Map %ls into the kernel? This loads a signed bridge driver and executes driver code. [y/N] ",
                path.c_str());

    std::wstring answer;
    if (!std::getline(std::wcin, answer)) {
        diag::error(L"no answer was received; the mapping was aborted.");
        return false;
    }

    const std::string lowered = text::lower(text::to_utf8(text::trim(answer)));
    if (lowered != "y" && lowered != "yes") {
        diag::error(L"the answer was not 'y'; the mapping was aborted.");
        return false;
    }

    diag::success(L"confirmed by the operator.");
    return true;
}

void hold_console(const Configuration& configuration) {
    if (configuration.no_pause) {
        return;
    }

    const HANDLE stdin_handle = GetStdHandle(STD_INPUT_HANDLE);
    unsigned long mode = 0;
    if (stdin_handle == nullptr || stdin_handle == INVALID_HANDLE_VALUE ||
        GetConsoleMode(stdin_handle, &mode) == 0) {
        return; // redirected or piped input: never block
    }

    diag::plain(L"Press Enter to close this window...");
    std::wstring ignored;
    std::getline(std::wcin, ignored);
}

int run_self_test() {
    const diag::EnvironmentReport report = diag::inspect_environment();
    const unsigned int blocking = diag::report_environment(report);

    diag::info(L"running the offline test suite...");
    selftest::register_pe_tests();
    selftest::register_platform_tests();
    selftest::register_resource_tests();
    selftest::register_executable_tests();
    const unsigned int failures = selftest::run_all();
    if (failures == 0) {
        diag::success(L"all offline tests passed.");
    } else {
        diag::error(L"%u offline test(s) failed.", failures);
    }

    if (blocking != 0) {
        diag::error(L"%u blocking environment problem(s) were reported above.", blocking);
    }
    return (blocking == 0 && failures == 0) ? kExitSuccess : kExitSelfTestFailures;
}

int run_map(const Configuration& configuration, int argc, wchar_t** argv) {
    std::wstring path;
    if (!resolve_path(configuration, path)) {
        return kExitFailure;
    }

    const unsigned long attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        diag::error(L"cannot access %ls: %ls", path.c_str(), diag::describe_last_error().c_str());
        return kExitFailure;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        diag::error(L"%ls is a directory; a .sys image file is required.", path.c_str());
        return kExitFailure;
    }
    if (text::extension_of(path) != L"sys") {
        diag::warning(L"%ls does not end in .sys; the image is still validated as a PE.", path.c_str());
    }

    pe::Image image;
    std::string error;
    if (!image.load_from_file(path, error)) {
        diag::error(L"the image could not be parsed: %ls", text::to_wide(error).c_str());
        return kExitFailure;
    }

    const pe::ValidationResult validation = pe::validate_kernel_image(image);
    for (const std::string& warning : validation.warnings) {
        diag::warning(L"%ls", text::to_wide(warning).c_str());
    }
    if (!validation.accepted) {
        diag::error(L"the image was rejected: %ls", text::to_wide(validation.rejection).c_str());
        diag::error(L"nothing was mapped and no kernel memory was touched.");
        return kExitFailure;
    }

    diag::success(L"the image is a well formed x64 native kernel driver PE (validation passed).");

    // Privileges: an unelevated instance relaunches itself through the UAC with
    // the same command line, and the elevated copy re-enters this flow from the
    // top with the image validated again.
    unsigned long elevated_exit_code = 0;
    const ElevationOutcome elevation = ensure_elevated(argc, argv, !configuration.no_elevation, elevated_exit_code);
    switch (elevation) {
    case ElevationOutcome::Relaunched:
        diag::info(L"propagating the elevated instance's exit code %lu.", elevated_exit_code);
        return static_cast<int>(elevated_exit_code != 0 ? elevated_exit_code : kExitSuccess);
    case ElevationOutcome::Failed:
        return kExitNoPrivileges;
    case ElevationOutcome::AlreadyElevated:
    default:
        break;
    }

    if (!configuration.assume_yes && !confirm_privileged_action(path)) {
        return kExitFailure;
    }

    if (!kernel::map_driver(image, configuration.bridge_driver_override, error)) {
        if (!error.empty()) {
            diag::error(L"%ls", text::to_wide(error).c_str());
        }
        return kExitFailure;
    }

    diag::success(L"the driver is mapped and its DriverEntry returned success.");
    return kExitSuccess;
}

} // namespace

int run(int argc, wchar_t* argv[]) {
    Configuration configuration;
    std::wstring parse_error;

    // Diagnostics attach before anything logs, so parse errors are visible too.
    diag::initialize(configuration.log_level);

    if (!parse(argc, argv, configuration, parse_error)) {
        diag::error(L"invalid arguments: %ls", parse_error.c_str());
        diag::plain(L"%ls", usage_text().c_str());
        return kExitFailure;
    }

    diag::set_level(configuration.log_level);
    print_banner();

    switch (configuration.mode) {
    case RunMode::ShowHelp:
        diag::plain(L"%ls", usage_text().c_str());
        return kExitSuccess;
    case RunMode::SelfTest:
        return run_self_test();
    case RunMode::MapDriver:
    default: {
        const int exit_code = run_map(configuration, argc, argv);
        hold_console(configuration);
        return exit_code;
    }
    }
}

} // namespace karto::app