#include "cli.hpp"
#include "log.hpp"
#include "mapper.hpp"
#include "pe.hpp"
#include "text.hpp"

#include <windows.h>

#include <string>

namespace {

const wchar_t kBanner[] =
    L"Kartographer - a minimal C++ kernel driver mapper for Windows x64.\n"
    L"It manually maps a .sys into non-paged pool instead of registering it "
    L"through the Service Control Manager.\n";

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    karto::log_init();
    karto::log_plain(L"%ls", kBanner);

    unsigned long elevated_exit_code = 0;
    const karto::Elevation elevation = karto::ensure_elevated(argc, argv, elevated_exit_code);
    switch (elevation) {
    case karto::Elevation::Relaunched:
        // The elevated copy reported the outcome; propagate it unchanged.
        return static_cast<int>(elevated_exit_code);
    case karto::Elevation::Failed:
        return 2;
    case karto::Elevation::AlreadyElevated:
    default:
        break;
    }

    std::wstring driver_path;
    std::string error;
    if (!karto::resolve_driver_path(argc, argv, driver_path, error)) {
        if (!error.empty()) {
            karto::log_err(L"%ls", karto::to_wide(error).c_str());
        }
        return 1;
    }

    karto::PeImage image;
    if (!karto::load_pe_image(driver_path, image, error)) {
        if (!error.empty()) {
            karto::log_err(L"%ls", karto::to_wide(error).c_str());
        }
        return 1;
    }

    const std::string validation = karto::validate_kernel_image(image);
    if (!validation.empty()) {
        karto::log_err(L"The image was rejected: %ls", karto::to_wide(validation).c_str());
        karto::hold_console();
        return 1;
    }

    if (!karto::image_declares_dll(image)) {
        karto::log_warn(L"Characteristics does not set IMAGE_FILE_DLL; real driver images usually ship 0x0022.");
    }

    karto::log_ok(L"The image is a well formed x64 native kernel driver PE (validation passed).");

    if (!karto::map_driver(image, error)) {
        if (!error.empty()) {
            karto::log_err(L"%ls", karto::to_wide(error).c_str());
        }
        karto::hold_console();
        return 1;
    }

    karto::log_ok(L"The driver is mapped and its DriverEntry returned success.");
    karto::hold_console();
    return 0;
}