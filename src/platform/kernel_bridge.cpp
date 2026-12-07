#include "platform/kernel_bridge.hpp"

#include "../compat/nt_types.hpp"
#include "../diag/log.hpp"
#include "../text.hpp"

#include <windows.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace karto::platform {
namespace {

// SystemModuleInformation = 11
constexpr unsigned long kSystemModuleInformation = 11u;
constexpr long kStatusSuccess = 0x00000000;
constexpr long kStatusInfoLengthMismatch = static_cast<long>(0xC0000004);

using NtQuerySystemInformationFn = long(NTAPI*)(unsigned long, void*, unsigned long, unsigned long*);

std::string base_name_of(const unsigned char* full_path, std::uint16_t offset) {
    if (offset >= 256u) {
        return std::string();
    }
    const char* path = reinterpret_cast<const char*>(full_path + offset);
    const char* name = path;
    for (const char* cursor = path; *cursor != '\0'; ++cursor) {
        if (*cursor == '\\' || *cursor == '/') {
            name = cursor + 1;
        }
    }
    return text::lower(std::string(name));
}

bool inside_buffer(const unsigned char* base, std::size_t limit, const void* pointer, std::size_t needed) {
    const unsigned char* start = static_cast<const unsigned char*>(pointer);
    return start >= base && start < base + limit && needed <= limit - static_cast<std::size_t>(start - base);
}

} // namespace

KernelBridge::CallStubGuard::CallStubGuard(BridgeDriver& device, std::uint64_t stub_address)
    : device_(device), address_(stub_address) {
    if (!device_.read(address_, original_, sizeof(original_))) {
        diag::error(L"cannot read the original bytes of the call stub at 0x%016llX.",
                    static_cast<unsigned long long>(address_));
        return;
    }

    if (original_[0] == 0x48 && original_[1] == 0xB8 && original_[10] == 0xFF && original_[11] == 0xE0) {
        diag::error(L"ntoskrnl!NtAddAtom already holds a call trampoline; another mapper appears to be running.");
        return;
    }

    armed_ = true;
}

KernelBridge::CallStubGuard::~CallStubGuard() {
    if (!armed_) {
        return;
    }
    armed_ = false;
    if (!device_.write_readonly(address_, original_, sizeof(original_))) {
        diag::error(L"failed to restore the call stub at 0x%016llX; a reboot may be required.",
                    static_cast<unsigned long long>(address_));
    }
}

KernelBridge::KernelBridge(BridgeDriver& device)
    : device_(device) {
}

bool KernelBridge::initialize(std::string& error) {
    if (!enumerate_modules()) {
        error = "could not enumerate the loaded kernel modules";
        return false;
    }

    for (const KernelModuleInfo& module : modules_) {
        if (module.name == "ntoskrnl.exe") {
            ntoskrnl_ = module.base;
            break;
        }
    }
    if (ntoskrnl_ == 0 && !modules_.empty()) {
        diag::warning(L"ntoskrnl.exe was not found by name; falling back to the first loaded module.");
        ntoskrnl_ = modules_.front().base;
    }
    if (ntoskrnl_ == 0) {
        error = "the ntoskrnl base address could not be determined";
        diag::error(L"%ls", text::to_wide(error).c_str());
        return false;
    }

    diag::info(L"ntoskrnl.exe is loaded at 0x%016llX.", static_cast<unsigned long long>(ntoskrnl_));

    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        error = "ntdll.dll is not loaded in this process";
        return false;
    }

    user_nt_add_atom_ = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtAddAtom"));
    if (user_nt_add_atom_ == nullptr) {
        error = "ntdll!NtAddAtom could not be resolved";
        diag::error(L"%ls", text::to_wide(error).c_str());
        return false;
    }

    kernel_nt_add_atom_ = export_address(ntoskrnl_, "NtAddAtom");
    if (kernel_nt_add_atom_ == 0) {
        error = "ntoskrnl!NtAddAtom could not be resolved";
        diag::error(L"%ls", text::to_wide(error).c_str());
        return false;
    }

    diag::success(L"kernel call primitive installed on ntoskrnl!NtAddAtom 0x%016llX.",
                  static_cast<unsigned long long>(kernel_nt_add_atom_));
    return true;
}

std::uint64_t KernelBridge::module_base(const std::string& name) const {
    const std::string lowered = text::lower(name);
    for (const KernelModuleInfo& module : modules_) {
        if (module.name == lowered) {
            return module.base;
        }
    }
    return 0;
}

bool KernelBridge::enumerate_modules() {
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        diag::error(L"ntdll.dll is not loaded in this process.");
        return false;
    }

    const auto query = reinterpret_cast<NtQuerySystemInformationFn>(GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (query == nullptr) {
        diag::error(L"ntdll!NtQuerySystemInformation could not be resolved.");
        return false;
    }

    std::vector<unsigned char> buffer(1u << 20);
    long status = kStatusInfoLengthMismatch;
    for (int attempt = 0; attempt < 6; ++attempt) {
        unsigned long needed = 0;
        status = query(kSystemModuleInformation, buffer.empty() ? nullptr : buffer.data(),
                       static_cast<unsigned long>(buffer.size()), &needed);
        if (status == kStatusSuccess) {
            break;
        }
        if (static_cast<std::size_t>(needed) <= buffer.size()) {
            break; // failure unrelated to the buffer size
        }
        buffer.resize(static_cast<std::size_t>(needed) + 4096u);
    }

    if (status != kStatusSuccess) {
        diag::error(L"NtQuerySystemInformation(SystemModuleInformation) failed: %ls",
                    diag::describe_ntstatus(status).c_str());
        return false;
    }

    const auto* modules = reinterpret_cast<const compat::SystemModules*>(buffer.data());
    const std::size_t capacity = buffer.size() / sizeof(compat::SystemModuleInformation);
    const std::size_t count = std::min<std::size_t>(modules->NumberOfModules, capacity);

    for (std::size_t index = 0; index < count; ++index) {
        const compat::SystemModuleInformation& module = modules->Modules[index];
        if (module.ImageBase == nullptr) {
            continue;
        }

        KernelModuleInfo info;
        info.name = base_name_of(module.FullPathName, module.OffsetToFileName);
        if (info.name.empty()) {
            continue;
        }
        info.base = reinterpret_cast<std::uint64_t>(module.ImageBase);
        info.size = module.ImageSize;
        modules_.push_back(info);
    }

    if (modules_.empty()) {
        diag::error(L"SystemModuleInformation reported no kernel modules.");
        return false;
    }

    diag::info(L"enumerated %Iu loaded kernel modules.", modules_.size());
    return true;
}

bool KernelBridge::read_module_headers(std::uint64_t module_base, IMAGE_DOS_HEADER& dos, IMAGE_NT_HEADERS64& nt,
                                       IMAGE_DATA_DIRECTORY& export_directory) {
    if (module_base == 0) {
        return false;
    }

    if (!device_.read(module_base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        diag::error(L"reading the DOS header at 0x%016llX failed.", static_cast<unsigned long long>(module_base));
        return false;
    }

    const std::uint64_t nt_address = module_base + static_cast<std::uint64_t>(dos.e_lfanew);
    if (!device_.read(nt_address, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) {
        diag::error(L"reading the NT headers at 0x%016llX failed.", static_cast<unsigned long long>(nt_address));
        return false;
    }

    export_directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (export_directory.VirtualAddress == 0 || export_directory.Size == 0) {
        diag::error(L"the kernel module at 0x%016llX has no export directory.",
                    static_cast<unsigned long long>(module_base));
        return false;
    }
    return true;
}

bool KernelBridge::load_export_directory(std::uint64_t module_base, ExportDirectoryView& view) {
    IMAGE_DOS_HEADER dos = {};
    IMAGE_NT_HEADERS64 nt = {};
    IMAGE_DATA_DIRECTORY directory = {};
    if (!read_module_headers(module_base, dos, nt, directory)) {
        return false;
    }

    // Name strings live in the export directory's neighbourhood, so read a
    // margin past the directory itself rather than exactly directory.Size.
    view.bytes.assign(static_cast<std::size_t>(directory.Size) + 0x10000u, 0);
    if (!device_.read(module_base + directory.VirtualAddress, view.bytes.data(), view.bytes.size())) {
        diag::error(L"reading the export directory of the module at 0x%016llX failed.",
                    static_cast<unsigned long long>(module_base));
        return false;
    }

    view.exports = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(view.bytes.data());
    view.delta = reinterpret_cast<std::uint64_t>(view.bytes.data()) -
                 static_cast<std::uint64_t>(directory.VirtualAddress);
    view.export_rva = directory.VirtualAddress;
    view.export_size = directory.Size;
    return true;
}

bool KernelBridge::is_forwarder(const ExportDirectoryView& view, std::uint64_t module_base, std::uint64_t address) {
    return address >= module_base + view.export_rva && address < module_base + view.export_rva + view.export_size;
}

std::uint64_t KernelBridge::export_address(std::uint64_t module_base, const char* function_name) {
    if (module_base == 0 || function_name == nullptr) {
        return 0;
    }

    ExportDirectoryView view;
    if (!load_export_directory(module_base, view)) {
        return 0;
    }

    const unsigned char* base = view.bytes.data();
    const std::size_t limit = view.bytes.size();
    if (!inside_buffer(base, limit, view.exports, sizeof(IMAGE_EXPORT_DIRECTORY))) {
        return 0;
    }

    const unsigned int name_count = view.exports->NumberOfNames;
    const unsigned int function_count = view.exports->NumberOfFunctions;

    const auto* names = reinterpret_cast<const unsigned int*>(view.exports->AddressOfNames + view.delta);
    const auto* ordinals = reinterpret_cast<const unsigned short*>(view.exports->AddressOfNameOrdinals + view.delta);
    const auto* functions = reinterpret_cast<const unsigned int*>(view.exports->AddressOfFunctions + view.delta);

    if (!inside_buffer(base, limit, names, sizeof(unsigned int) * static_cast<std::size_t>(name_count)) ||
        !inside_buffer(base, limit, ordinals, sizeof(unsigned short) * static_cast<std::size_t>(name_count)) ||
        !inside_buffer(base, limit, functions, sizeof(unsigned int) * static_cast<std::size_t>(function_count))) {
        diag::error(L"the export tables of the module at 0x%016llX are outside the read window.",
                    static_cast<unsigned long long>(module_base));
        return 0;
    }

    for (unsigned int index = 0; index < name_count; ++index) {
        const char* name = reinterpret_cast<const char*>(static_cast<std::uint64_t>(names[index]) + view.delta);
        if (!inside_buffer(base, limit, name, 2)) {
            continue;
        }

        char current[256] = {};
        std::size_t length = 0;
        while (length + 1 < sizeof(current) && inside_buffer(base, limit, name + length, 1) && name[length] != '\0') {
            current[length] = name[length];
            ++length;
        }
        if (length + 1 >= sizeof(current)) {
            continue; // absurdly long export name, not ours
        }

        if (_stricmp(current, function_name) != 0) {
            continue;
        }

        const unsigned int ordinal = ordinals[index];
        if (ordinal >= function_count) {
            return 0;
        }
        const std::uint64_t function_offset = static_cast<std::uint64_t>(functions[ordinal]);
        if (function_offset == 0) {
            return 0;
        }

        const std::uint64_t address = module_base + function_offset;
        if (is_forwarder(view, module_base, address)) {
            diag::warning(L"%hs is forwarded by the kernel; export forwarding is not supported.", function_name);
            return 0;
        }
        return address;
    }

    return 0;
}

std::uint64_t KernelBridge::export_address_by_ordinal(std::uint64_t module_base, std::uint16_t ordinal) {
    if (module_base == 0 || ordinal == 0) {
        return 0;
    }

    ExportDirectoryView view;
    if (!load_export_directory(module_base, view)) {
        return 0;
    }

    const unsigned char* base = view.bytes.data();
    const std::size_t limit = view.bytes.size();
    if (!inside_buffer(base, limit, view.exports, sizeof(IMAGE_EXPORT_DIRECTORY))) {
        return 0;
    }

    const unsigned int function_count = view.exports->NumberOfFunctions;
    const auto* functions = reinterpret_cast<const unsigned int*>(view.exports->AddressOfFunctions + view.delta);
    if (!inside_buffer(base, limit, functions, sizeof(unsigned int) * static_cast<std::size_t>(function_count))) {
        return 0;
    }

    if (static_cast<unsigned int>(ordinal) < view.exports->Base) {
        return 0;
    }
    const unsigned int index = static_cast<unsigned int>(ordinal) - view.exports->Base;
    if (index >= function_count) {
        return 0;
    }

    const std::uint64_t function_offset = static_cast<std::uint64_t>(functions[index]);
    if (function_offset == 0) {
        return 0;
    }

    const std::uint64_t address = module_base + function_offset;
    if (is_forwarder(view, module_base, address)) {
        diag::warning(L"ordinal %u is forwarded by the kernel; export forwarding is not supported.", ordinal);
        return 0;
    }
    return address;
}

} // namespace karto::platform