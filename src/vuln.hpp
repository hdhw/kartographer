#pragma once
// Kernel primitive: Intel's signed iqvw64e.sys bridge driver.
//
// The driver implements IOCTL 0x80862007 as an "IoctlMemoryCopy" handler that
// copies between a caller supplied user buffer and a caller supplied kernel
// address with no validation of the target. Kartographer uses it for exactly
// two things: reading and writing kernel memory. Everything the mapper does
// (pool allocation, image writes, relocation/patched bytes, the NtAddAtom call
// trampoline) is built on top of those two primitives.

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>

namespace karto {

class Iqvw64eDriver {
public:
    Iqvw64eDriver() = default;
    ~Iqvw64eDriver();

    Iqvw64eDriver(const Iqvw64eDriver&) = delete;
    Iqvw64eDriver& operator=(const Iqvw64eDriver&) = delete;

    // Registers (or reuses) the service, starts it and opens \Device\Nal.
    bool load(const std::wstring& image_path, std::string& error);
    // Stops and removes the service when we are the ones who created it.
    void unload();

    bool is_loaded() const;

    bool read(std::uint64_t address, void* buffer, std::size_t size);
    bool write(std::uint64_t address, const void* buffer, std::size_t size);
    // Read-only kernel text pages: translate, MmMapIoSpace, copy, unmap.
    bool write_readonly(std::uint64_t address, const void* buffer, std::size_t size);
    bool fill(std::uint64_t address, std::uint8_t value, std::size_t size);

    bool translate_physical(std::uint64_t virtual_address, std::uint64_t& physical_address);
    std::uint64_t map_io_space(std::uint64_t physical_address, std::size_t size);
    bool unmap_io_space(std::uint64_t virtual_address, std::size_t size);

    // Service and device names, also used by the log output.
    static const wchar_t* service_name();
    static const wchar_t* device_name();

private:
    bool control(std::uint32_t code, void* request, std::size_t size) const;

    HANDLE device_ = nullptr;
    void* scm_ = nullptr;
    void* service_ = nullptr;
    bool owns_service_ = false;
};

} // namespace karto