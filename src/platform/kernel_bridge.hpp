#pragma once
// Windows API layer: the kernel context.
//
// Resolves exported kernel routines by reading the PE export tables of loaded
// kernel modules through the bridge driver, and turns the read/write primitive
// into a call primitive by temporarily redirecting ntoskrnl!NtAddAtom.
//
// The redirect is *always* undone by an RAII guard, including on failure paths,
// because a leaked trampoline in kernel text crashes the machine on the next
// NtAddAtom call. That is the single most dangerous piece of this project, so
// it is deliberately small and guarded.

#include <cstdint>
#include <cstring>
#include <string>
#include <type_traits>
#include <vector>
#include <windows.h>

#include "../diag/log.hpp"
#include "platform/bridge_driver.hpp"

namespace karto::platform {

struct KernelModuleInfo {
    std::string name;
    std::uint64_t base = 0;
    std::uint32_t size = 0;
};

class BridgeDriver;

class KernelBridge {
public:
    explicit KernelBridge(BridgeDriver& device);

    // Enumerates loaded kernel modules and locates the NtAddAtom stub.
    bool initialize(std::string& error);

    std::uint64_t ntoskrnl_base() const { return ntoskrnl_; }
    const std::vector<KernelModuleInfo>& modules() const { return modules_; }
    std::uint64_t module_base(const std::string& name) const;

    std::uint64_t export_address(std::uint64_t module_base, const char* function_name);
    std::uint64_t export_address_by_ordinal(std::uint64_t module_base, std::uint16_t ordinal);

    // Calls kernel_function_address(argument_1, ...) in the System context.
    // At most four arguments are supported, matching the x64 user-mode ABI the
    // NtAddAtom bridge rides on.
    template <typename T, typename... Arguments>
    bool call(T* result, std::uint64_t kernel_function_address, Arguments... arguments);

private:
    struct ExportDirectoryView {
        std::vector<unsigned char> bytes;
        const IMAGE_EXPORT_DIRECTORY* exports = nullptr;
        std::uint64_t delta = 0;
        std::uint64_t export_rva = 0;
        std::uint64_t export_size = 0;
    };

    // Restores the twelve original bytes of ntoskrnl!NtAddAtom when it goes
    // out of scope, whatever happens in between.
    class CallStubGuard {
    public:
        CallStubGuard(BridgeDriver& device, std::uint64_t stub_address);
        ~CallStubGuard();

        CallStubGuard(const CallStubGuard&) = delete;
        CallStubGuard& operator=(const CallStubGuard&) = delete;

        bool armed() const { return armed_; }

    private:
        BridgeDriver& device_;
        std::uint64_t address_;
        std::uint8_t original_[12] = {};
        bool armed_ = false;
    };

    bool enumerate_modules();
    bool read_module_headers(std::uint64_t module_base, IMAGE_DOS_HEADER& dos, IMAGE_NT_HEADERS64& nt,
                            IMAGE_DATA_DIRECTORY& export_directory);
    bool load_export_directory(std::uint64_t module_base, ExportDirectoryView& view);
    static bool is_forwarder(const ExportDirectoryView& view, std::uint64_t module_base, std::uint64_t address);

    BridgeDriver& device_;
    std::vector<KernelModuleInfo> modules_;
    std::uint64_t ntoskrnl_ = 0;
    void* user_nt_add_atom_ = nullptr;
    std::uint64_t kernel_nt_add_atom_ = 0;
};

} // namespace karto::platform

// The call primitive is a template so result types stay as they are (NTSTATUS,
// PVOID, void, ...); the definition stays in the header.
namespace karto::platform {

template <typename T, typename... Arguments>
bool KernelBridge::call(T* result, std::uint64_t kernel_function_address, Arguments... arguments) {
    static_assert(sizeof...(Arguments) <= 4, "the NtAddAtom bridge forwards at most four arguments");

    if (kernel_function_address == 0 || user_nt_add_atom_ == nullptr || kernel_nt_add_atom_ == 0) {
        diag::error(L"the kernel call primitive is not initialised.");
        return false;
    }

    CallStubGuard guard(device_, kernel_nt_add_atom_);
    if (!guard.armed()) {
        return false;
    }

    // mov rax, <target>; jmp rax
    std::uint8_t trampoline[] = {0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xE0};
    std::memcpy(&trampoline[2], &kernel_function_address, sizeof(kernel_function_address));

    if (!device_.write_readonly(kernel_nt_add_atom_, trampoline, sizeof(trampoline))) {
        return false;
    }

    using KernelFunction = T(__stdcall*)(Arguments...);
    auto kernel_function = reinterpret_cast<KernelFunction>(user_nt_add_atom_);

    if constexpr (std::is_same_v<T, void>) {
        (void)kernel_function(arguments...);
    } else {
        T value = kernel_function(arguments...);
        if (result != nullptr) {
            *result = value;
        }
    }
    return true;
}

} // namespace karto::platform