#pragma once
// PE parsing and kernel-driver image validation.
//
// Nothing here touches kernel memory: it exists purely so that karto.exe can
// refuse garbage input (text files, user-mode executables, truncated images)
// before a single byte is written through the bridge driver.

#include <cstdint>
#include <string>
#include <vector>
#include <windows.h>

namespace karto {

struct PeImage {
    std::vector<unsigned char> raw;
    const IMAGE_DOS_HEADER* dos = nullptr;
    const IMAGE_NT_HEADERS64* nt = nullptr;
    const IMAGE_SECTION_HEADER* sections = nullptr;

    std::uint64_t preferred_base() const {
        return nt != nullptr ? static_cast<std::uint64_t>(nt->OptionalHeader.ImageBase) : 0;
    }
    std::uint32_t image_size() const {
        return nt != nullptr ? static_cast<std::uint32_t>(nt->OptionalHeader.SizeOfImage) : 0;
    }
    std::uint32_t entry_point_rva() const {
        return nt != nullptr ? static_cast<std::uint32_t>(nt->OptionalHeader.AddressOfEntryPoint) : 0;
    }
};

// Reads a file and locates its headers. Fails fast on anything that is not a
// minimally well formed PE32+ file.
bool load_pe_image(const std::wstring& path, PeImage& image, std::string& error);

// Full pre-map validation. Returns an empty string when the image can be
// mapped, otherwise a human readable reason.
std::string validate_kernel_image(const PeImage& image);

// True when Characteristics carries IMAGE_FILE_DLL. Most real driver images
// do not set that bit, so it is reported as a warning rather than an error.
bool image_declares_dll(const PeImage& image);

} // namespace karto