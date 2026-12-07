#pragma once
// Windows API layer: the kernel bridge driver (Intel's signed iqvw64e.sys).
//
// The driver exposes an IOCTL that copies between a caller supplied user buffer
// and a caller supplied kernel address without validating either. With an open
// handle on \Device\Nal that yields a kernel read/write primitive, which is all
// the mapper needs. Nothing else in the project is allowed to talk to the
// kernel: privileged behaviour is confined to this file and kernel/mapper.cpp.
//
// Ownership rules, enforced by HandleGuard/SgcGuard members:
//   * the device handle is closed exactly once;
//   * a service this class registered is stopped and deleted on teardown or on
//     any failure path after registration;
//   * a pre-existing service (someone else registered it) is left exactly as
//     it was found - only our handle to it is closed.
//
// A new vulnerable driver is deliberately NOT added to the project: one
// dependency, one attack surface.

#include <cstddef>
#include <cstdint>
#include <string>
#include <windows.h>

namespace karto::platform {

class BridgeDriver {
public:
    BridgeDriver() = default;
    ~BridgeDriver();

    BridgeDriver(const BridgeDriver&) = delete;
    BridgeDriver& operator=(const BridgeDriver&) = delete;

    // Registers (or reuses) the service, starts it and opens \Device\Nal.
    // On any failure the object is left in the "not loaded" state with every
    // resource it owned released.
    bool load(const std::wstring& image_path, std::string& error);

    // Stops and deletes a service this instance registered, closes handles.
    void unload();

    bool is_loaded() const;

    bool read(std::uint64_t address, void* buffer, std::size_t size);
    bool write(std::uint64_t address, const void* buffer, std::size_t size);

    // Writes through MmMapIoSpace when the target page is read-only kernel text.
    bool write_readonly(std::uint64_t address, const void* buffer, std::size_t size);

    bool fill(std::uint64_t address, std::uint8_t value, std::size_t size);

    bool translate_physical(std::uint64_t virtual_address, std::uint64_t& physical_address);
    std::uint64_t map_io_space(std::uint64_t physical_address, std::size_t size);
    bool unmap_io_space(std::uint64_t virtual_address, std::size_t size);

    static const wchar_t* service_name();
    static const wchar_t* device_name();
    static const wchar_t* default_file_name();

private:
    bool control(std::uint32_t code, void* request, std::size_t size) const;

    // Small internal guard types: no exceptions cross the module boundary, so
    // a scope guard is both sufficient and cheaper than a shared_ptr policy.
    struct ScHandle {
        void* handle = nullptr;
        ~ScHandle();
        void reset(void* value);
    };

    HANDLE device_ = nullptr;
    ScHandle scm_;
    ScHandle service_;
    bool owns_service_ = false;
};

} // namespace karto::platform