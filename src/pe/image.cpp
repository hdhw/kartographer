#include "pe/image.hpp"

#include "../diag/log.hpp"
#include "../text.hpp"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace karto::pe {
namespace {

// 512 MB ceiling: anything larger is a corrupt (or hostile) image.
constexpr std::uint64_t kMaxFileSize = 512ull * 1024ull * 1024ull;
// The PE32+ optional header is a fixed 240 bytes; a file that claims otherwise
// is malformed and its section table cannot be located reliably.
constexpr std::uint16_t kExpectedOptionalHeaderSize = 240;
constexpr std::uint16_t kMaxSections = 96;

bool add_overflows(std::uint64_t left, std::uint64_t right, std::uint64_t& result) noexcept {
    result = left + right;
    return result < left;
}

std::string describe_error_w(unsigned long code) {
    return text::to_utf8(diag::describe_last_error(code));
}

} // namespace

bool Image::load_from_file(const std::wstring& path, std::string& error) {
    const unsigned long attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        error = "cannot access the image file: " + describe_error_w(GetLastError());
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        error = "the supplied path is a directory, not a driver image";
        return false;
    }

    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        error = "cannot open the image file for reading";
        return false;
    }

    const std::streamoff length = stream.tellg();
    if (length <= 0 || static_cast<std::uint64_t>(length) > kMaxFileSize) {
        error = "the image file is empty or larger than the 512 MB sanity ceiling";
        return false;
    }

    raw_.clear();
    raw_.resize(static_cast<std::size_t>(static_cast<std::uint64_t>(length)));
    stream.seekg(0, std::ios::beg);
    if (!stream.read(reinterpret_cast<char*>(raw_.data()), length)) {
        error = "the image file could not be read completely";
        raw_.clear();
        return false;
    }
    stream.close();

    return load_from_memory(raw_.data(), raw_.size(), error);
}

bool Image::load_from_memory(const void* data, std::size_t size, std::string& error) {
    dos_ = nullptr;
    nt_ = nullptr;
    sections_ = nullptr;
    section_count_ = 0;
    optional_header_size_ = 0;

    if (data == nullptr || size == 0) {
        error = "the image buffer is empty";
        return false;
    }
    if (size < sizeof(IMAGE_DOS_HEADER)) {
        error = "the file is smaller than a DOS header";
        return false;
    }

    // Keep our own copy so callers can hand us a pointer into their own buffer.
    raw_.assign(static_cast<const std::uint8_t*>(data),
                static_cast<const std::uint8_t*>(data) + size);

    dos_ = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_.data());
    if (dos_->e_magic != IMAGE_DOS_SIGNATURE) {
        error = "DOS signature (MZ) is missing";
        dos_ = nullptr;
        return false;
    }

    std::uint64_t e_lfanew = static_cast<std::uint64_t>(static_cast<std::int32_t>(dos_->e_lfanew));
    if (e_lfanew < 0x40u) {
        error = "e_lfanew is below the minimum DOS header size";
        dos_ = nullptr;
        return false;
    }
    std::uint64_t header_end = 0;
    if (add_overflows(e_lfanew, sizeof(IMAGE_NT_HEADERS64), header_end)) {
        error = "e_lfanew overflows the address space";
        dos_ = nullptr;
        return false;
    }
    if (!range_in_file(e_lfanew, sizeof(IMAGE_NT_HEADERS64))) {
        error = "the NT headers fall outside the file (truncated image?)";
        dos_ = nullptr;
        return false;
    }

    nt_ = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw_.data() + e_lfanew);
    if (nt_->Signature != IMAGE_NT_SIGNATURE) {
        error = "NT signature (PE) is missing";
        nt_ = nullptr;
        dos_ = nullptr;
        return false;
    }
    if (nt_->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        error = "optional header magic is not PE32+ (only AMD64 images are mappable)";
        nt_ = nullptr;
        dos_ = nullptr;
        return false;
    }

    const std::uint16_t optional_header_size = nt_->FileHeader.SizeOfOptionalHeader;
    if (optional_header_size != kExpectedOptionalHeaderSize) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "SizeOfOptionalHeader is %u, expected %u for a PE32+ image",
                  optional_header_size,
                  kExpectedOptionalHeaderSize);
        error = reason;
        nt_ = nullptr;
        dos_ = nullptr;
        return false;
    }
    optional_header_size_ = optional_header_size;

    section_count_ = nt_->FileHeader.NumberOfSections;
    if (section_count_ == 0) {
        error = "the image declares zero sections";
        nt_ = nullptr;
        dos_ = nullptr;
        return false;
    }
    if (section_count_ > kMaxSections) {
        char reason[256] = {};
        sprintf_s(reason,
                  sizeof(reason),
                  "the image declares %u sections, more than the %u sanity ceiling",
                  section_count_,
                  kMaxSections);
        error = reason;
        nt_ = nullptr;
        dos_ = nullptr;
        return false;
    }

    // Locate the section table and prove it ends inside the file.
    const std::uint64_t section_offset = e_lfanew + 4u + sizeof(IMAGE_FILE_HEADER) + optional_header_size;
    if (!range_in_file(section_offset, static_cast<std::uint64_t>(section_count_) * sizeof(IMAGE_SECTION_HEADER))) {
        error = "the section table extends past the end of the file (truncated image?)";
        nt_ = nullptr;
        dos_ = nullptr;
        return false;
    }
    sections_ = reinterpret_cast<const IMAGE_SECTION_HEADER*>(raw_.data() + section_offset);

    const std::uint32_t size_of_headers = nt_->OptionalHeader.SizeOfHeaders;
    if (size_of_headers < section_offset + static_cast<std::uint64_t>(section_count_) *
                                                   sizeof(IMAGE_SECTION_HEADER)) {
        error = "SizeOfHeaders does not cover the section table";
        nt_ = nullptr;
        dos_ = nullptr;
        sections_ = nullptr;
        return false;
    }
    if (!range_in_file(size_of_headers, 1) && size_of_headers != 0) {
        error = "SizeOfHeaders extends past the end of the file";
        nt_ = nullptr;
        dos_ = nullptr;
        sections_ = nullptr;
        return false;
    }

    return true;
}

std::size_t Image::section_table_offset() const noexcept {
    if (nt_ == nullptr) {
        return 0;
    }
    return static_cast<std::size_t>(dos_->e_lfanew) + 4u + sizeof(IMAGE_FILE_HEADER) + optional_header_size_;
}

std::uint64_t Image::preferred_base() const noexcept {
    return nt_ != nullptr ? static_cast<std::uint64_t>(nt_->OptionalHeader.ImageBase) : 0;
}

std::uint32_t Image::image_size() const noexcept {
    return nt_ != nullptr ? nt_->OptionalHeader.SizeOfImage : 0;
}

std::uint32_t Image::entry_point_rva() const noexcept {
    return nt_ != nullptr ? nt_->OptionalHeader.AddressOfEntryPoint : 0;
}

std::uint32_t Image::directory_rva(std::uint32_t index) const noexcept {
    if (nt_ == nullptr || index >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
        return 0;
    }
    if (index >= nt_->OptionalHeader.NumberOfRvaAndSizes) {
        return 0;
    }
    return nt_->OptionalHeader.DataDirectory[index].VirtualAddress;
}

std::uint32_t Image::directory_size(std::uint32_t index) const noexcept {
    if (nt_ == nullptr || index >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
        return 0;
    }
    if (index >= nt_->OptionalHeader.NumberOfRvaAndSizes) {
        return 0;
    }
    return nt_->OptionalHeader.DataDirectory[index].Size;
}

std::uint16_t Image::directory_count() const noexcept {
    if (nt_ == nullptr) {
        return 0;
    }
    return nt_->OptionalHeader.NumberOfRvaAndSizes < IMAGE_NUMBEROF_DIRECTORY_ENTRIES
               ? static_cast<std::uint16_t>(nt_->OptionalHeader.NumberOfRvaAndSizes)
               : static_cast<std::uint16_t>(IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
}

bool Image::declares_dll() const noexcept {
    if (nt_ == nullptr) {
        return false;
    }
    return (nt_->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
}

bool Image::range_in_image(std::uint64_t rva, std::uint64_t size) const noexcept {
    if (nt_ == nullptr) {
        return false;
    }
    const std::uint64_t image_size = nt_->OptionalHeader.SizeOfImage;
    if (size == 0) {
        return rva < image_size;
    }
    if (rva >= image_size) {
        return false;
    }
    std::uint64_t end = 0;
    if (add_overflows(rva, size, end)) {
        return false;
    }
    return end <= image_size;
}

bool Image::range_in_file(std::uint64_t file_offset, std::uint64_t size) const noexcept {
    if (size == 0) {
        return file_offset <= raw_.size();
    }
    if (file_offset > raw_.size()) {
        return false;
    }
    std::uint64_t end = 0;
    if (add_overflows(file_offset, size, end)) {
        return false;
    }
    return end <= raw_.size();
}

} // namespace karto::pe