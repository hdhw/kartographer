#include "selftest/pe_fixtures.hpp"

#include <windows.h>

#include <cstring>
#include <vector>

namespace karto::selftest {
namespace {

constexpr std::uint32_t kHeaderSize = 0x400;
constexpr std::uint32_t kSectionAlignment = 0x1000;
constexpr std::uint32_t kFileAlignment = 0x200;
constexpr std::uint32_t kSizeOfImage = 0x3000;
constexpr std::uint16_t kFileCharacteristics = 0x0022; // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
constexpr std::uint16_t kSectionCount = 2;
constexpr std::uint32_t kTextRva = 0x1000;
constexpr std::uint32_t kRdataRva = 0x2000;
constexpr std::uint32_t kRdataRawPointer = 0x800;
constexpr std::uint32_t kFileSize = 0x2200;

void append_relocation_block(std::vector<std::uint8_t>& bytes, std::uint32_t rva) {
    // One relocation block: header (8 bytes) + 2 entries.
    bytes.insert(bytes.end(), {0x00, 0x10, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00});
    const std::uint16_t first = static_cast<std::uint16_t>((IMAGE_REL_BASED_DIR64 << 12) | 0x008);
    const std::uint16_t second = static_cast<std::uint16_t>((IMAGE_REL_BASED_DIR64 << 12) | 0x018);
    bytes.push_back(static_cast<std::uint8_t>(first & 0xFF));
    bytes.push_back(static_cast<std::uint8_t>(first >> 8));
    bytes.push_back(static_cast<std::uint8_t>(second & 0xFF));
    bytes.push_back(static_cast<std::uint8_t>(second >> 8));
    (void)rva;
}

} // namespace

void write_u16(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint16_t value) {
    bytes[offset + 0] = static_cast<std::uint8_t>(value & 0xFF);
    bytes[offset + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
}

void write_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value) {
    for (unsigned int index = 0; index < 4; ++index) {
        bytes[offset + index] = static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF);
    }
}

void write_u64(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint64_t value) {
    for (unsigned int index = 0; index < 8; ++index) {
        bytes[offset + index] = static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF);
    }
}

SyntheticImage build_valid_image() {
    SyntheticImage image;
    image.bytes.assign(kFileSize, 0);

    // --- DOS header -------------------------------------------------------
    write_u16(image.bytes, 0x00, IMAGE_DOS_SIGNATURE);
    write_u32(image.bytes, 0x3C, 0x80);

    constexpr std::uint32_t e_lfanew = 0x80;

    // --- NT headers -------------------------------------------------------
    write_u32(image.bytes, e_lfanew, IMAGE_NT_SIGNATURE);

    image.layout.machine_offset = e_lfanew + 4;
    image.layout.characteristics_offset = e_lfanew + 4 + 18;
    image.layout.number_of_sections_offset = e_lfanew + 4 + 2;
    image.layout.optional_header_size_offset = e_lfanew + 4 + 16; // SizeOfOptionalHeader
    image.layout.section_table_offset = e_lfanew + 4 + 20 + 240;

    write_u16(image.bytes, image.layout.machine_offset, IMAGE_FILE_MACHINE_AMD64);
    write_u16(image.bytes, image.layout.number_of_sections_offset, kSectionCount);
    write_u16(image.bytes, e_lfanew + 4 + 16, 240); // SizeOfOptionalHeader
    write_u16(image.bytes, image.layout.characteristics_offset, kFileCharacteristics);

    constexpr std::uint32_t optional_offset = e_lfanew + 4 + 20;
    image.layout.subsystem_offset = optional_offset + 68;
    image.layout.size_of_image_offset = optional_offset + 56;
    image.layout.size_of_headers_offset = optional_offset + 60;
    image.layout.section_alignment_offset = optional_offset + 32;
    image.layout.file_alignment_offset = optional_offset + 36;
    image.layout.entry_point_offset = optional_offset + 16;
    image.layout.number_of_rva_and_sizes_offset = optional_offset + 108;

    write_u16(image.bytes, optional_offset + 0, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    write_u16(image.bytes, optional_offset + 2, 14);         // linker version
    write_u32(image.bytes, image.layout.entry_point_offset, kTextRva);
    write_u32(image.bytes, optional_offset + 24, 0x0000000140000000ULL & 0xFFFFFFFF); // ImageBase (low)
    write_u32(image.bytes, optional_offset + 28, 0x0000000140000000ULL >> 32);        // ImageBase (high)
    write_u32(image.bytes, image.layout.section_alignment_offset, kSectionAlignment);
    write_u32(image.bytes, image.layout.file_alignment_offset, kFileAlignment);
    write_u32(image.bytes, image.layout.size_of_headers_offset, kHeaderSize);
    write_u16(image.bytes, image.layout.subsystem_offset, IMAGE_SUBSYSTEM_NATIVE);
    write_u32(image.bytes, image.layout.size_of_image_offset, kSizeOfImage);
    write_u32(image.bytes, image.layout.number_of_rva_and_sizes_offset, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);

    // --- relocation directory (index 5) inside .rdata ---------------------
    constexpr std::size_t relocation_directory_rva_index = 5;
    constexpr std::size_t import_directory_rva_index = 1;
    constexpr std::size_t data_directory_offset = optional_offset + 112;

    image.layout.relocation_directory_offset = data_directory_offset + relocation_directory_rva_index * 8;
    image.layout.import_directory_offset = data_directory_offset + import_directory_rva_index * 8;

    std::vector<std::uint8_t> relocation_directory;
    append_relocation_block(relocation_directory, kRdataRva);
    // The loader maps this section at RVA kRdataRva from file offset
    // kRdataRawPointer, so the directory must be written there.
    std::memcpy(&image.bytes[kRdataRawPointer], relocation_directory.data(), relocation_directory.size());

    write_u32(image.bytes, image.layout.relocation_directory_offset, kRdataRva);
    write_u32(image.bytes, image.layout.relocation_directory_offset + 4, 16);

    // --- section table ----------------------------------------------------
    auto write_section = [&](std::size_t index, const char* name, std::uint32_t virtual_address,
                             std::uint32_t virtual_size, std::uint32_t raw_pointer, std::uint32_t raw_size,
                             std::uint32_t characteristics) {
        const std::size_t base = image.layout.section_table_offset + index * 40;
        std::memset(&image.bytes[base], 0, 8);
        std::memcpy(&image.bytes[base], name, std::strlen(name) < 8 ? std::strlen(name) : 8);
        write_u32(image.bytes, base + 8, virtual_size);
        write_u32(image.bytes, base + 12, virtual_address);
        write_u32(image.bytes, base + 16, raw_size);
        write_u32(image.bytes, base + 20, raw_pointer);
        write_u32(image.bytes, base + 36, characteristics);
    };

    write_section(0, ".text", kTextRva, 0x400, 0x400, 0x400,
                  IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ);
    write_section(1, ".rdata", kRdataRva, 0x200, kRdataRawPointer, 0x200,
                  IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);

    // Some bytes in .text so the copy stage has something to move.
    for (std::size_t index = 0; index < 0x200; ++index) {
        image.bytes[0x400 + index] = static_cast<std::uint8_t>(0x90);
    }

    return image;
}

SyntheticImage with_truncated_headers(const SyntheticImage& image) {
    SyntheticImage result = image;
    result.bytes.resize(0x100); // DOS + NT headers only: no room for the section table
    return result;
}

SyntheticImage with_bad_dos_magic(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u16(result.bytes, 0x00, 0x5A4D ^ 0xFFFF);
    return result;
}

SyntheticImage with_wrong_machine(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u16(result.bytes, result.layout.machine_offset, IMAGE_FILE_MACHINE_I386);
    return result;
}

SyntheticImage with_wrong_subsystem(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u16(result.bytes, result.layout.subsystem_offset, IMAGE_SUBSYSTEM_WINDOWS_GUI);
    return result;
}

SyntheticImage with_missing_executable_characteristic(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u16(result.bytes, result.layout.characteristics_offset, 0x0020); // large addresses only
    return result;
}

SyntheticImage with_zero_image_size(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, result.layout.size_of_image_offset, 0);
    return result;
}

SyntheticImage with_huge_image_size(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, result.layout.size_of_image_offset, 0x7FFFFFF0u);
    return result;
}

SyntheticImage with_unaligned_image_size(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, result.layout.size_of_image_offset, 0x3001u);
    return result;
}

SyntheticImage with_section_overflow(const SyntheticImage& image) {
    SyntheticImage result = image;
    // .text now ends at 0x1000 + 0x3000 = past SizeOfImage.
    write_u32(result.bytes, result.layout.section_table_offset + 8, 0x3000);
    return result;
}

SyntheticImage with_raw_data_past_eof(const SyntheticImage& image) {
    SyntheticImage result = image;
    // .text claims 0x400 raw bytes at file offset 0x1F00 (past the 0x2200 file).
    write_u32(result.bytes, result.layout.section_table_offset + 16, 0x400);
    write_u32(result.bytes, result.layout.section_table_offset + 20, 0x1F00);
    return result;
}

SyntheticImage with_virtual_address_overflow(const SyntheticImage& image) {
    SyntheticImage result = image;
    // VirtualAddress + VirtualSize overflows a 32-bit unsigned integer.
    write_u32(result.bytes, result.layout.section_table_offset + 12, 0xFFFFFFF0u);
    write_u32(result.bytes, result.layout.section_table_offset + 8, 0x1000u);
    return result;
}

SyntheticImage with_no_entry_point(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, result.layout.entry_point_offset, 0);
    return result;
}

SyntheticImage with_entry_point_outside_image(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, result.layout.entry_point_offset, kSizeOfImage + 0x1000);
    return result;
}

SyntheticImage with_invalid_section_alignment(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, result.layout.section_alignment_offset, kFileAlignment / 4);
    return result;
}

SyntheticImage with_excessive_sections(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u16(result.bytes, result.layout.number_of_sections_offset, 200);
    return result;
}

SyntheticImage with_directory_outside_image(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, result.layout.relocation_directory_offset, kSizeOfImage - 8);
    write_u32(result.bytes, result.layout.relocation_directory_offset + 4, 0x1000);
    return result;
}

SyntheticImage with_optional_header_size_lying(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u16(result.bytes, result.layout.optional_header_size_offset, 240 * 2);
    return result;
}

SyntheticImage with_nt_signature_removed(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, 0x80, 0x0000FFFF);
    return result;
}

SyntheticImage with_lfanew_out_of_range(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u32(result.bytes, 0x3C, 0x7FFFFFF0);
    return result;
}

SyntheticImage with_empty_sections(const SyntheticImage& image) {
    SyntheticImage result = image;
    write_u16(result.bytes, result.layout.number_of_sections_offset, 0);
    return result;
}

} // namespace karto::selftest