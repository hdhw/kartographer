#include "pe.hpp"

#include "log.hpp"

#include <windows.h>

#include <cstdio>
#include <fstream>
#include <string>

namespace karto {
namespace {

constexpr std::uint32_t kMaxImageSize = 256u * 1024u * 1024u; // 256 MB virtual image: sanity ceiling
constexpr std::uint16_t kMaxSections = 96;

} // namespace

bool load_pe_image(const std::wstring& path, PeImage& image, std::string& error) {
    const unsigned long attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        error = "cannot access the image file";
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        error = "the supplied path is a directory";
        return false;
    }

    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        error = "cannot open the image file for reading";
        return false;
    }

    const std::streamoff length = stream.tellg();
    if (length <= 0 || static_cast<std::uint64_t>(length) > 512ull * 1024ull * 1024ull) {
        error = "the image file is empty or larger than 512 MB";
        return false;
    }

    image.raw.clear();
    image.raw.resize(static_cast<size_t>(static_cast<std::uint64_t>(length)));
    stream.seekg(0, std::ios::beg);
    if (!stream.read(reinterpret_cast<char*>(image.raw.data()), length)) {
        error = "the image file could not be read completely";
        image.raw.clear();
        return false;
    }
    stream.close();

    log_step(L"Read %Iu bytes from %ls.", image.raw.size(), path.c_str());

    if (image.raw.size() < sizeof(IMAGE_DOS_HEADER)) {
        error = "file is smaller than a DOS header";
        return false;
    }

    image.dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image.raw.data());
    if (image.dos->e_magic != IMAGE_DOS_SIGNATURE) {
        error = "DOS signature (MZ) is missing";
        image.dos = nullptr;
        return false;
    }

    if (image.dos->e_lfanew <= 0x40 ||
        static_cast<std::uint64_t>(image.dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > image.raw.size()) {
        error = "e_lfanew or the NT headers fall outside the file";
        image.dos = nullptr;
        return false;
    }

    image.nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        reinterpret_cast<const unsigned char*>(image.raw.data()) + image.dos->e_lfanew);
    if (image.nt->Signature != IMAGE_NT_SIGNATURE) {
        error = "NT signature (PE) is missing";
        image.dos = nullptr;
        image.nt = nullptr;
        return false;
    }
    if (image.nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        error = "optional header magic is not PE32+";
        image.dos = nullptr;
        image.nt = nullptr;
        return false;
    }

    image.sections = IMAGE_FIRST_SECTION(image.nt);
    return true;
}

std::string validate_kernel_image(const PeImage& image) {
    if (image.dos == nullptr || image.nt == nullptr) {
        return "the image has no mapped PE headers (not a PE file?)";
    }

    const IMAGE_FILE_HEADER& file_header = image.nt->FileHeader;
    const IMAGE_OPTIONAL_HEADER64& optional_header = image.nt->OptionalHeader;

    if (file_header.Machine != IMAGE_FILE_MACHINE_AMD64) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "machine type 0x%04X is not IMAGE_FILE_MACHINE_AMD64 (0x%04X)",
                  file_header.Machine,
                  IMAGE_FILE_MACHINE_AMD64);
        return reason;
    }

    if ((file_header.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) == 0) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "characteristics 0x%04X lack IMAGE_FILE_EXECUTABLE_IMAGE",
                  file_header.Characteristics);
        return reason;
    }

    // NOTE: IMAGE_FILE_DLL is deliberately not enforced here. The common value for
// driver Characteristics is 0x0022 (EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE):
// neither the vendored iqvw64e.sys nor typical driver builds set IMAGE_FILE_DLL,
// so a hard requirement would reject every real .sys. image_declares_dll() lets
// the caller warn about it instead.

    if (optional_header.Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "subsystem %u is not IMAGE_SUBSYSTEM_NATIVE (%u)",
                  optional_header.Subsystem,
                  IMAGE_SUBSYSTEM_NATIVE);
        return reason;
    }

    if (optional_header.SizeOfImage == 0) {
        return "SizeOfImage is zero";
    }
    if (optional_header.SizeOfImage > kMaxImageSize) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "SizeOfImage 0x%X is larger than the 256 MB sanity ceiling",
                  optional_header.SizeOfImage);
        return reason;
    }
    if (optional_header.SizeOfImage < optional_header.SizeOfHeaders) {
        return "SizeOfImage is smaller than SizeOfHeaders";
    }
    if ((optional_header.SizeOfImage & 0xFFF) != 0) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "SizeOfImage 0x%X is not page aligned",
                  optional_header.SizeOfImage);
        return reason;
    }

    if (file_header.NumberOfSections == 0) {
        return "the image declares zero sections";
    }
    if (file_header.NumberOfSections > kMaxSections) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "the image declares %u sections, more than the %u sanity ceiling",
                  file_header.NumberOfSections,
                  kMaxSections);
        return reason;
    }

    const IMAGE_SECTION_HEADER* sections = image.sections;
    for (unsigned short index = 0; index < file_header.NumberOfSections; ++index) {
        const IMAGE_SECTION_HEADER& section = sections[index];
        const std::uint64_t virtual_end =
            static_cast<std::uint64_t>(section.VirtualAddress) + static_cast<std::uint64_t>(section.Misc.VirtualSize);
        if (virtual_end > optional_header.SizeOfImage) {
            char reason[320] = {};
            sprintf_s(reason,
                      sizeof(reason),
                      "section %.*s ends at 0x%llX, past SizeOfImage 0x%X",
                      static_cast<int>(sizeof(section.Name)),
                      reinterpret_cast<const char*>(section.Name),
                      virtual_end,
                      optional_header.SizeOfImage);
            return reason;
        }
        if (static_cast<std::uint64_t>(section.PointerToRawData) + static_cast<std::uint64_t>(section.SizeOfRawData) >
            image.raw.size()) {
            char reason[320] = {};
            sprintf_s(reason,
                      sizeof(reason),
                      "section %.*s raw data ends past the end of the file",
                      static_cast<int>(sizeof(section.Name)),
                      reinterpret_cast<const char*>(section.Name));
            return reason;
        }
    }

    if (optional_header.AddressOfEntryPoint == 0) {
        return "AddressOfEntryPoint is zero; there is no DriverEntry to call";
    }
    if (optional_header.AddressOfEntryPoint >= optional_header.SizeOfImage) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "AddressOfEntryPoint 0x%X is outside the image (SizeOfImage 0x%X)",
                  optional_header.AddressOfEntryPoint,
                  optional_header.SizeOfImage);
        return reason;
    }

    if (optional_header.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size != 0 &&
        (optional_header.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress % 4) != 0) {
        return "the relocation directory RVA is not 4-byte aligned";
    }

    return std::string();
}

bool image_declares_dll(const PeImage& image) {
    if (image.nt == nullptr) {
        return false;
    }
    return (image.nt->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
}

} // namespace karto