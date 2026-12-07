#pragma once
// PE parser.
//
// This module performs *structural* parsing only: it locates the headers and
// section table, and refuses to hand back anything that points outside the
// file. Semantic checks ("is this a mappable kernel driver?") live in
// pe/validate.hpp. Both layers assume the file is hostile.

#include <cstdint>
#include <string>
#include <vector>
#include <windows.h>

namespace karto::pe {

class Image {
public:
    Image() = default;
    ~Image() = default;

    Image(const Image&) = delete;
    Image& operator=(const Image&) = delete;

    // Reads a file from disk. Returns false with a reason in `error`.
    bool load_from_file(const std::wstring& path, std::string& error);

    // Parses an in-memory image (used by the tests and the self test).
    bool load_from_memory(const void* data, std::size_t size, std::string& error);

    bool loaded() const noexcept { return nt_ != nullptr; }

    const std::vector<std::uint8_t>& raw() const noexcept { return raw_; }
    std::size_t file_size() const noexcept { return raw_.size(); }

    const IMAGE_DOS_HEADER* dos() const noexcept { return dos_; }
    const IMAGE_NT_HEADERS64* nt() const noexcept { return nt_; }
    const IMAGE_SECTION_HEADER* sections() const noexcept { return sections_; }
    std::uint16_t section_count() const noexcept { return section_count_; }
    std::uint16_t optional_header_size() const noexcept { return optional_header_size_; }

    // File offset of the section table, for bounds aware callers.
    std::size_t section_table_offset() const noexcept;

    std::uint64_t preferred_base() const noexcept;
    std::uint32_t image_size() const noexcept;
    std::uint32_t entry_point_rva() const noexcept;
    std::uint32_t directory_rva(std::uint32_t index) const noexcept;
    std::uint32_t directory_size(std::uint32_t index) const noexcept;
    std::uint16_t directory_count() const noexcept;

    bool declares_dll() const noexcept;

    // True when rva..rva+size lies inside the mapped image, with overflow safe
    // arithmetic. All multi-byte reads through this parser must pass one of
    // these checks first.
    bool range_in_image(std::uint64_t rva, std::uint64_t size) const noexcept;
    // True when file_offset..file_offset+size lies inside the file on disk.
    bool range_in_file(std::uint64_t file_offset, std::uint64_t size) const noexcept;

private:
    std::vector<std::uint8_t> raw_;
    const IMAGE_DOS_HEADER* dos_ = nullptr;
    const IMAGE_NT_HEADERS64* nt_ = nullptr;
    const IMAGE_SECTION_HEADER* sections_ = nullptr;
    std::uint16_t section_count_ = 0;
    std::uint16_t optional_header_size_ = 0;
};

} // namespace karto::pe