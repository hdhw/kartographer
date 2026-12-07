#pragma once
// Test fixtures: synthetic kernel driver images built in memory.
//
// No binary test files are committed: every case builds exactly the image it
// needs, including the deliberately malformed ones (truncation, overflowing
// RVAs, bogus section tables), which keeps the fixtures in sync with the
// validation rules and makes the integer overflow cases exact.

#include <cstdint>
#include <string>
#include <vector>

namespace karto::selftest {

// Field offsets for the synthetic images, used by the mutation helpers.
struct ImageLayout {
    std::uint32_t e_lfanew_offset = 0x3C;
    std::uint32_t machine_offset = 0;
    std::uint32_t characteristics_offset = 0;
    std::uint32_t subsystem_offset = 0;
    std::uint32_t size_of_image_offset = 0;
    std::uint32_t size_of_headers_offset = 0;
    std::uint32_t section_alignment_offset = 0;
    std::uint32_t file_alignment_offset = 0;
    std::uint32_t entry_point_offset = 0;
    std::uint32_t number_of_rva_and_sizes_offset = 0;
    std::uint32_t number_of_sections_offset = 0;
    std::uint32_t optional_header_size_offset = 0;
    std::uint32_t section_table_offset = 0;
    std::uint32_t relocation_directory_offset = 0;
    std::uint32_t import_directory_offset = 0;
};

struct SyntheticImage {
    std::vector<std::uint8_t> bytes;
    ImageLayout layout;
};

// A minimal, structurally sound PE32+ kernel driver image:
//   headers (0x400 bytes) + .text at 0x1000 + .rdata at 0x2000.
// characteristics is the realistic 0x0022 (no IMAGE_FILE_DLL), so the fixture
// doubles as a regression test that real-world drivers are not rejected.
SyntheticImage build_valid_image();

// Mutation helpers: each returns the image with exactly one thing broken.
SyntheticImage with_truncated_headers(const SyntheticImage& image);
SyntheticImage with_bad_dos_magic(const SyntheticImage& image);
SyntheticImage with_wrong_machine(const SyntheticImage& image);
SyntheticImage with_wrong_subsystem(const SyntheticImage& image);
SyntheticImage with_missing_executable_characteristic(const SyntheticImage& image);
SyntheticImage with_zero_image_size(const SyntheticImage& image);
SyntheticImage with_huge_image_size(const SyntheticImage& image);
SyntheticImage with_unaligned_image_size(const SyntheticImage& image);
SyntheticImage with_section_overflow(const SyntheticImage& image);
SyntheticImage with_raw_data_past_eof(const SyntheticImage& image);
SyntheticImage with_virtual_address_overflow(const SyntheticImage& image);
SyntheticImage with_no_entry_point(const SyntheticImage& image);
SyntheticImage with_entry_point_outside_image(const SyntheticImage& image);
SyntheticImage with_invalid_section_alignment(const SyntheticImage& image);
SyntheticImage with_excessive_sections(const SyntheticImage& image);
SyntheticImage with_directory_outside_image(const SyntheticImage& image);
SyntheticImage with_optional_header_size_lying(const SyntheticImage& image);
SyntheticImage with_nt_signature_removed(const SyntheticImage& image);
SyntheticImage with_lfanew_out_of_range(const SyntheticImage& image);
SyntheticImage with_empty_sections(const SyntheticImage& image);

// Raw byte writers used by the mutations.
void write_u16(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint16_t value);
void write_u32(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint32_t value);
void write_u64(std::vector<std::uint8_t>& bytes, std::size_t offset, std::uint64_t value);

} // namespace karto::selftest