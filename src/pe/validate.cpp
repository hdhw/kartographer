#include "pe/validate.hpp"

#include <windows.h>

#include <cstdio>
#include <string>

namespace karto::pe {
namespace {

constexpr std::uint32_t kMaxImageSize = 256u * 1024u * 1024u; // sanity ceiling

std::string format(const char* template_text, ...) {
    va_list arguments;
    va_start(arguments, template_text);
    char buffer[512] = {};
    _vsnprintf_s(buffer, sizeof(buffer), _TRUNCATE, template_text, arguments);
    va_end(arguments);
    return std::string(buffer);
}

std::string section_name(const IMAGE_SECTION_HEADER& section) {
    char name[sizeof(section.Name) + 1] = {};
    std::memcpy(name, section.Name, sizeof(section.Name));
    return std::string(name);
}

bool add_overflows(std::uint64_t left, std::uint64_t right, std::uint64_t& result) noexcept {
    result = left + right;
    return result < left;
}

} // namespace

bool image_declares_dll(const Image& image) {
    return image.declares_dll();
}

ValidationResult validate_kernel_image(const Image& image) {
    ValidationResult result;

    if (!image.loaded()) {
        result.rejection = "the image has no mapped PE headers (not a PE file?)";
        return result;
    }

    const IMAGE_FILE_HEADER& file_header = image.nt()->FileHeader;
    const IMAGE_OPTIONAL_HEADER64& optional_header = image.nt()->OptionalHeader;

    // --- machine -----------------------------------------------------------
    if (file_header.Machine != IMAGE_FILE_MACHINE_AMD64) {
        result.rejection = format("machine type 0x%04X is not IMAGE_FILE_MACHINE_AMD64 (0x%04X)",
                                  file_header.Machine,
                                  IMAGE_FILE_MACHINE_AMD64);
        return result;
    }

    // --- linker flags ------------------------------------------------------
    if ((file_header.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) == 0) {
        result.rejection = format("characteristics 0x%04X lack IMAGE_FILE_EXECUTABLE_IMAGE",
                                  file_header.Characteristics);
        return result;
    }
    if (!image.declares_dll()) {
        result.warnings.push_back(
            "Characteristics does not set IMAGE_FILE_DLL; real driver images usually ship 0x0022");
    }

    // --- subsystem ---------------------------------------------------------
    if (optional_header.Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        result.rejection = format("subsystem %u is not IMAGE_SUBSYSTEM_NATIVE (%u)",
                                  optional_header.Subsystem,
                                  IMAGE_SUBSYSTEM_NATIVE);
        return result;
    }

    // --- image size --------------------------------------------------------
    if (optional_header.SizeOfImage == 0) {
        result.rejection = "SizeOfImage is zero";
        return result;
    }
    if (optional_header.SizeOfImage > kMaxImageSize) {
        result.rejection = format("SizeOfImage 0x%X is larger than the 256 MB sanity ceiling",
                                  optional_header.SizeOfImage);
        return result;
    }
    if ((optional_header.SizeOfImage & 0xFFFu) != 0) {
        result.rejection = format("SizeOfImage 0x%X is not page aligned",
                                  optional_header.SizeOfImage);
        return result;
    }
    if (optional_header.SizeOfImage < optional_header.SizeOfHeaders) {
        result.rejection = "SizeOfImage is smaller than SizeOfHeaders";
        return result;
    }
    if ((optional_header.SizeOfHeaders % optional_header.FileAlignment) != 0) {
        result.warnings.push_back(
            format("SizeOfHeaders 0x%X is not a multiple of FileAlignment 0x%X",
                   optional_header.SizeOfHeaders,
                   optional_header.FileAlignment));
    }
    if (optional_header.SectionAlignment != 0 &&
        optional_header.FileAlignment != 0 &&
        optional_header.SectionAlignment < optional_header.FileAlignment) {
        result.rejection = format("SectionAlignment 0x%X is smaller than FileAlignment 0x%X",
                                  optional_header.SectionAlignment,
                                  optional_header.FileAlignment);
        return result;
    }

    // --- data directory count ----------------------------------------------
    if (optional_header.NumberOfRvaAndSizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
        result.rejection = format("NumberOfRvaAndSizes %u exceeds the %u entries a PE32+ image can declare",
                                  optional_header.NumberOfRvaAndSizes,
                                  IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        return result;
    }

    // --- sections ----------------------------------------------------------
    const IMAGE_SECTION_HEADER* sections = image.sections();
    const std::uint16_t section_count = image.section_count();
    const std::uint32_t image_size = optional_header.SizeOfImage;

    for (std::uint16_t index = 0; index < section_count; ++index) {
        const IMAGE_SECTION_HEADER& section = sections[index];
        const std::string name = section_name(section);

        std::uint64_t virtual_end = 0;
        if (add_overflows(section.VirtualAddress, section.Misc.VirtualSize, virtual_end) ||
            virtual_end > image_size) {
            result.rejection = format("section %hs ends at 0x%llX, past SizeOfImage 0x%X",
                                      name.c_str(),
                                      virtual_end,
                                      image_size);
            return result;
        }

        std::uint64_t raw_end = 0;
        if (add_overflows(section.PointerToRawData, section.SizeOfRawData, raw_end)) {
            result.rejection = format("section %hs raw data pointers overflow", name.c_str());
            return result;
        }
        if (!image.range_in_file(section.PointerToRawData, section.SizeOfRawData)) {
            result.rejection = format("section %hs raw data ends past the end of the file", name.c_str());
            return result;
        }

        // The loader maps raw bytes at VirtualAddress, so the raw size is the
        // second bound on the virtual range.
        std::uint64_t mapped_end = 0;
        if (add_overflows(section.VirtualAddress, section.SizeOfRawData, mapped_end) ||
            mapped_end > image_size) {
            result.rejection = format("section %hs raw data extends past SizeOfImage 0x%X", name.c_str(),
                                      image_size);
            return result;
        }

        if (section.VirtualAddress != 0 && optional_header.SectionAlignment != 0 &&
            (section.VirtualAddress % optional_header.SectionAlignment) != 0) {
            result.rejection = format("section %hs VirtualAddress 0x%X is not SectionAlignment aligned",
                                      name.c_str(),
                                      section.VirtualAddress);
            return result;
        }
    }

    // --- entry point -------------------------------------------------------
    const std::uint32_t entry_point = optional_header.AddressOfEntryPoint;
    if (entry_point == 0) {
        result.rejection = "AddressOfEntryPoint is zero; there is no DriverEntry to call";
        return result;
    }
    if (entry_point >= image_size) {
        result.rejection = format("AddressOfEntryPoint 0x%X is outside the image (SizeOfImage 0x%X)",
                                  entry_point,
                                  image_size);
        return result;
    }

    bool entry_is_executable = false;
    for (std::uint16_t index = 0; index < section_count; ++index) {
        const IMAGE_SECTION_HEADER& section = sections[index];
        if (entry_point >= section.VirtualAddress &&
            entry_point < static_cast<std::uint64_t>(section.VirtualAddress) + section.Misc.VirtualSize) {
            entry_is_executable = (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
            break;
        }
    }
    if (!entry_is_executable) {
        result.warnings.push_back(
            format("AddressOfEntryPoint 0x%X does not live in an executable section", entry_point));
    }

    // --- directories the mapper walks --------------------------------------
    const std::uint32_t used_directories[] = {IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_IMPORT};
    for (std::uint32_t directory : used_directories) {
        const std::uint32_t rva = image.directory_rva(directory);
        const std::uint32_t size = image.directory_size(directory);
        if (rva == 0 || size == 0) {
            continue;
        }
        if (!image.range_in_image(rva, size)) {
            result.rejection = format("data directory %u (RVA 0x%X, size 0x%X) lies outside the image",
                                      directory,
                                      rva,
                                      size);
            return result;
        }
    }

    result.accepted = true;
    return result;
}

} // namespace karto::pe