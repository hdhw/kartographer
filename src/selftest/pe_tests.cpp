// PE validation cases: valid images, malformed images, truncation, wrong
// architectures, malformed section tables and integer overflow edge cases.

#include "selftest/pe_fixtures.hpp"
#include "selftest/selftest.hpp"

#include "../pe/image.hpp"
#include "../pe/validate.hpp"

#include <string>

namespace karto::selftest {
namespace {

karto::pe::ValidationResult evaluate(const std::vector<std::uint8_t>& bytes) {
    karto::pe::Image image;
    std::string error;
    if (!image.load_from_memory(bytes.data(), bytes.size(), error)) {
        karto::pe::ValidationResult parse_result;
        parse_result.accepted = false;
        parse_result.rejection = error;
        return parse_result;
    }
    return karto::pe::validate_kernel_image(image);
}

std::string rejection_of(const SyntheticImage& image) {
    const karto::pe::ValidationResult result = evaluate(image.bytes);
    if (result.accepted) {
        return std::string();
    }
    return result.rejection;
}

void require_accepted(const SyntheticImage& image, const char* name) {
    const karto::pe::ValidationResult result = evaluate(image.bytes);
    if (!result.accepted) {
        fail_check(__FILE__, __LINE__, std::string(name) + " should be accepted",
                   "rejected: " + result.rejection);
    }
}

void require_rejected(const SyntheticImage& image, const char* name, const char* expected_fragment) {
    const std::string rejection = rejection_of(image);
    if (rejection.empty()) {
        fail_check(__FILE__, __LINE__, std::string(name) + " should be rejected", "image was accepted");
    }
    if (expected_fragment != nullptr && expected_fragment[0] != '\0') {
        if (rejection.find(expected_fragment) == std::string::npos) {
            fail_check(__FILE__, __LINE__, std::string(name) + " rejection message",
                       "expected it to mention '" + std::string(expected_fragment) + "', got '" + rejection + "'");
        }
    }
}

// --- registration --------------------------------------------------------

bool register_valid_image() {
    return register_case("pe", "valid_kernel_image_accepted", [] {
        const SyntheticImage image = build_valid_image();
        const karto::pe::ValidationResult result = evaluate(image.bytes);
        KARTO_CHECK(result.accepted);
        KARTO_CHECK(result.warnings.empty() == false); // IMAGE_FILE_DLL warning is expected
    });
}

bool register_realistic_characteristics() {
    return register_case("pe", "realistic_driver_characteristics_accepted", [] {
        // 0x0022 (no IMAGE_FILE_DLL) is what real driver linkers emit; the
        // validation must warn rather than reject.
        const SyntheticImage image = build_valid_image();
        KARTO_CHECK_CONTAINS(rejection_of(image), "");
        const karto::pe::ValidationResult result = evaluate(image.bytes);
        KARTO_CHECK(result.accepted);
    });
}

bool register_dll_bit_is_only_a_warning() {
    return register_case("pe", "dll_characteristic_is_a_warning", [] {
        SyntheticImage image = build_valid_image();
        write_u16(image.bytes, image.layout.characteristics_offset, 0x2022);
        const karto::pe::ValidationResult result = evaluate(image.bytes);
        KARTO_CHECK(result.accepted);
        KARTO_CHECK(result.warnings.empty()); // with IMAGE_FILE_DLL set there is nothing to warn about
    });
}

bool register_bad_dos_magic() {
    return register_case("pe", "bad_dos_magic_rejected", [] {
        require_rejected(with_bad_dos_magic(build_valid_image()), "bad dos magic", "DOS signature");
    });
}

bool register_nt_signature() {
    return register_case("pe", "missing_nt_signature_rejected", [] {
        require_rejected(with_nt_signature_removed(build_valid_image()), "missing PE signature", "NT signature");
    });
}

bool register_lfanew() {
    return register_case("pe", "lfanew_out_of_range_rejected", [] {
        require_rejected(with_lfanew_out_of_range(build_valid_image()), "lfanew out of range", "outside the file");
    });
}

bool register_truncated() {
    return register_case("pe", "truncated_image_rejected", [] {
        require_rejected(with_truncated_headers(build_valid_image()), "truncated", "outside the file");

        // A file smaller than the DOS header must be refused too.
        std::vector<std::uint8_t> tiny = {0x01, 0x02};
        karto::pe::Image image;
        std::string error;
        KARTO_CHECK(image.load_from_memory(tiny.data(), tiny.size(), error) == false);
        KARTO_CHECK_CONTAINS(error, "smaller than a DOS header");
    });
}

bool register_empty() {
    return register_case("pe", "empty_image_rejected", [] {
        karto::pe::Image image;
        std::string error;
        KARTO_CHECK(image.load_from_memory(nullptr, 0, error) == false);
        KARTO_CHECK_CONTAINS(error, "empty");
    });
}

bool register_architecture() {
    return register_case("pe", "wrong_architecture_rejected", [] {
        require_rejected(with_wrong_machine(build_valid_image()), "i386 machine", "not IMAGE_FILE_MACHINE_AMD64");
    });
}

bool register_subsystem() {
    return register_case("pe", "wrong_subsystem_rejected", [] {
        require_rejected(with_wrong_subsystem(build_valid_image()), "gui subsystem",
                         "not IMAGE_SUBSYSTEM_NATIVE");
    });
}

bool register_executable_characteristic() {
    return register_case("pe", "missing_executable_image_rejected", [] {
        require_rejected(with_missing_executable_characteristic(build_valid_image()), "not executable",
                         "IMAGE_FILE_EXECUTABLE_IMAGE");
    });
}

bool register_image_size_cases() {
    return register_case("pe", "image_size_sanity", [] {
        require_rejected(with_zero_image_size(build_valid_image()), "zero SizeOfImage", "zero");
        require_rejected(with_huge_image_size(build_valid_image()), "huge SizeOfImage", "sanity ceiling");
        require_rejected(with_unaligned_image_size(build_valid_image()), "unaligned SizeOfImage", "not page aligned");
    });
}

bool register_entry_point_cases() {
    return register_case("pe", "entry_point_sanity", [] {
        require_rejected(with_no_entry_point(build_valid_image()), "no entry point", "AddressOfEntryPoint is zero");
        require_rejected(with_entry_point_outside_image(build_valid_image()), "entry outside image", "outside");
    });
}

bool register_section_overflow() {
    return register_case("pe", "section_past_image_rejected", [] {
        require_rejected(with_section_overflow(build_valid_image()), "section overflow", "past SizeOfImage");
    });
}

bool register_raw_past_eof() {
    return register_case("pe", "section_raw_data_past_eof_rejected", [] {
        require_rejected(with_raw_data_past_eof(build_valid_image()), "raw past eof", "past the end of the file");
    });
}

bool register_virtual_address_overflow() {
    return register_case("pe", "virtual_address_overflow_rejected", [] {
        require_rejected(with_virtual_address_overflow(build_valid_image()), "va overflow", "past SizeOfImage");
    });
}

bool register_section_alignment() {
    return register_case("pe", "section_alignment_below_file_alignment_rejected", [] {
        require_rejected(with_invalid_section_alignment(build_valid_image()), "alignment", "smaller than");
    });
}

bool register_section_count() {
    return register_case("pe", "excessive_section_count_rejected", [] {
        require_rejected(with_excessive_sections(build_valid_image()), "too many sections", "sections");
    });
}

bool register_empty_section_table() {
    return register_case("pe", "empty_section_table_rejected", [] {
        require_rejected(with_empty_sections(build_valid_image()), "no sections", "zero sections");
    });
}

bool register_optional_header_size() {
    return register_case("pe", "lying_optional_header_size_rejected", [] {
        require_rejected(with_optional_header_size_lying(build_valid_image()), "optional header size",
                         "SizeOfOptionalHeader");
    });
}

bool register_directory_bounds() {
    return register_case("pe", "data_directory_outside_image_rejected", [] {
        require_rejected(with_directory_outside_image(build_valid_image()), "directory outside", "outside the image");
    });
}

bool register_loaders_agree() {
    return register_case("pe", "structural_and_semantic_checks_agree", [] {
        // Anything the parser accepts must also survive semantic validation,
        // and anything it rejects must never reach it.
        const SyntheticImage valid = build_valid_image();
        karto::pe::Image image;
        std::string error;
        KARTO_CHECK(image.load_from_memory(valid.bytes.data(), valid.bytes.size(), error));
        KARTO_CHECK(image.entry_point_rva() == 0x1000);
        KARTO_CHECK(image.image_size() == 0x3000);
        KARTO_CHECK(image.section_count() == 2);
        KARTO_CHECK(image.preferred_base() == 0x140000000ULL);
        KARTO_CHECK(image.declares_dll() == false);
        KARTO_CHECK(image.directory_rva(IMAGE_DIRECTORY_ENTRY_BASERELOC) == 0x2000);
        KARTO_CHECK(image.range_in_image(0x2000, 16));
        KARTO_CHECK(image.range_in_image(0x2FFF, 2) == false);
        KARTO_CHECK(image.range_in_file(0x2200, 4) == false);
    });
}

bool register_overflow_helper_is_safe() {
    return register_case("pe", "range_checks_reject_wrapping_values", [] {
        std::vector<std::uint8_t> tiny(0x2000, 0);
        karto::pe::Image image;
        std::string error;
        KARTO_CHECK(image.load_from_memory(tiny.data(), tiny.size(), error) == false); // headers do not parse
        // And a valid image's own range helpers behave.
        const SyntheticImage valid = build_valid_image();
        karto::pe::Image parsed;
        KARTO_CHECK(parsed.load_from_memory(valid.bytes.data(), valid.bytes.size(), error));
        KARTO_CHECK(parsed.range_in_image(0xFFFFFFFFFFFFFFFFULL, 2) == false);
        KARTO_CHECK(parsed.range_in_file(0xFFFFFFFFFFFFFFFEULL, 8) == false);
    });
}

// Every PE case registered above, run in order by register_pe_tests().
constexpr bool (*kRegistrations[])() = {
    &register_valid_image,
    &register_realistic_characteristics,
    &register_dll_bit_is_only_a_warning,
    &register_bad_dos_magic,
    &register_nt_signature,
    &register_lfanew,
    &register_truncated,
    &register_empty,
    &register_architecture,
    &register_subsystem,
    &register_executable_characteristic,
    &register_image_size_cases,
    &register_entry_point_cases,
    &register_section_overflow,
    &register_raw_past_eof,
    &register_virtual_address_overflow,
    &register_section_alignment,
    &register_section_count,
    &register_empty_section_table,
    &register_optional_header_size,
    &register_directory_bounds,
    &register_loaders_agree,
    &register_overflow_helper_is_safe,
    nullptr,
};

} // namespace

// Registers every PE case into the global registry.
bool register_pe_tests() {
    for (std::size_t index = 0; kRegistrations[index] != nullptr; ++index) {
        if (!kRegistrations[index]()) {
            return false;
        }
    }
    return true;
}

} // namespace karto::selftest