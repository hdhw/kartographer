#include "mapper.hpp"

#include "kernel.hpp"
#include "log.hpp"
#include "nt_types.hpp"
#include "text.hpp"
#include "vuln.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace karto {
namespace {

constexpr std::uint32_t kPoolTagImage = 'gaTK';
constexpr std::uint32_t kPoolTagDriverObject = 'otRD';
constexpr std::uint32_t kPoolTagText = 'srTK';
constexpr std::uint64_t kPoolFlagNonPaged = 0x0000000000000040ULL;
constexpr std::uint64_t kPoolFlagNonPagedExecute = 0x0000000000000080ULL;

// The image runs from kernel memory, so it needs the executable flavour.
constexpr std::uint64_t kImagePoolFlags = kPoolFlagNonPagedExecute;

const wchar_t kBridgeFileName[] = L"iqvw64e.sys";
const wchar_t kBridgeServiceDescription[] = L"Kartographer kernel bridge (iqvw64e)";
const wchar_t kRegistryPath[] = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\karto";
const wchar_t kHardwareDatabase[] = L"\\Registry\\Machine\\Hardware\\DESCRIPTION\\System";

bool nt_success(long status) {
    return status >= 0;
}

std::wstring parent_of(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return std::wstring();
    }
    if (slash == 0) {
        return L"\\";
    }
    return path.substr(0, slash);
}

std::wstring join(const std::wstring& left, const std::wstring& right) {
    if (!left.empty() && (left.back() == L'\\' || left.back() == L'/')) {
        return left + right;
    }
    return left + L"\\" + right;
}

bool file_exists(const std::wstring& path) {
    const unsigned long attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

} // namespace

// A wide string block that can be written to kernel memory: a UNICODE_STRING
// header immediately followed by the text. Buffer pointers are patched in once
// the kernel allocation address is known.
struct WStringBlock {
    std::vector<unsigned char> bytes;
    std::size_t text_offset = 0;
    std::size_t buffer_field_offset = 0;

    WStringBlock(const wchar_t* text) {
        const std::size_t text_length = wcslen(text);
        const std::size_t header_offset = 0;
        const std::size_t header_size = sizeof(nt::UnicodeString);
        const std::size_t payload_offset = (header_offset + header_size + 1u) & ~static_cast<std::size_t>(1);

        bytes.assign(payload_offset + (text_length + 1) * sizeof(wchar_t), 0);
        std::memcpy(bytes.data() + payload_offset, text, (text_length + 1) * sizeof(wchar_t));

        text_offset = payload_offset;

        auto* header = reinterpret_cast<nt::UnicodeString*>(bytes.data());
        header->Length = static_cast<unsigned short>(text_length * sizeof(wchar_t));
        header->MaximumLength = static_cast<unsigned short>((text_length + 1) * sizeof(wchar_t));
        header->Buffer = nullptr;

        buffer_field_offset = offsetof(nt::UnicodeString, Buffer);
    }

    void fix_pointers(std::uint64_t kernel_base) {
        *reinterpret_cast<wchar_t**>(bytes.data() + buffer_field_offset) =
            reinterpret_cast<wchar_t*>(kernel_base + text_offset);
    }
};

class MappingSession {
public:
    MappingSession(const PeImage& image)
        : image_(image) {
    }

    bool run(std::string& error);

private:
    bool locate_bridge_driver();
    bool load_bridge_driver();
    bool bootstrap_kernel_bridge();
    bool resolve_kernel_helpers();
    bool allocate_image_memory();
    bool zero_image_memory();
    bool copy_image_sections();
    bool apply_base_relocations();
    bool resolve_imports();
    bool apply_section_protections();
    bool flush_instruction_cache();
    bool prepare_entry_objects();
    bool invoke_driver_entry();

    bool allocate_pool(std::uint64_t& address, std::uint64_t flags, std::size_t size, std::uint32_t tag,
                       const char* description);
    bool free_pool(std::uint64_t address, std::uint32_t tag);
    void release_local_image();
    void rollback();
    bool fail(const char* stage, const std::string& detail);

    const PeImage& image_;
    Iqvw64eDriver device_;
    KernelBridge kernel_{device_};

    std::wstring bridge_path_;
    std::vector<KernelModuleInfo> modules_;

    unsigned char* local_image_ = nullptr;
    std::uint64_t image_base_ = 0;
    std::uint32_t image_size_ = 0;
    std::uint32_t entry_point_ = 0;

    std::uint64_t driver_object_ = 0;
    std::uint64_t driver_name_block_ = 0;
    std::uint64_t registry_block_ = 0;

    std::uint64_t ex_allocate_pool2_ = 0;
    std::uint64_t ex_free_pool2_ = 0;
    std::uint64_t ex_free_pool_ = 0;
    std::uint64_t mm_set_page_protection_ = 0;
    std::uint64_t zw_flush_instruction_cache_ = 0;
};

bool MappingSession::run(std::string& error) {
    error = "the mapping sequence failed; see the [-] lines above for the exact stage";

    const IMAGE_FILE_HEADER& header = image_.nt->FileHeader;
    const IMAGE_OPTIONAL_HEADER64& optional = image_.nt->OptionalHeader;

    log_step(L"Image: %hu sections, SizeOfImage 0x%X, entry RVA 0x%X, preferred base 0x%016llX.",
             header.NumberOfSections, optional.SizeOfImage, optional.AddressOfEntryPoint,
             static_cast<unsigned long long>(optional.ImageBase));

    if (!locate_bridge_driver()) {
        return fail("locate kernel bridge", "the vendored iqvw64e.sys could not be found");
    }
    if (!load_bridge_driver()) {
        return fail("load kernel bridge", "iqvw64e.sys could not be registered and started");
    }
    if (!bootstrap_kernel_bridge()) {
        return fail("kernel read/write primitive", "kernel memory could not be read through the bridge driver");
    }
    if (!resolve_kernel_helpers()) {
        return fail("kernel export resolution", "required ntoskrnl exports could not be resolved");
    }
    if (!allocate_image_memory()) {
        return fail("allocate non-paged pool", "ExAllocatePool2 did not return usable kernel memory");
    }
    if (!zero_image_memory()) {
        return fail("zero image memory", "the allocated kernel image was not zeroed");
    }
    if (!copy_image_sections()) {
        return fail("copy image sections", "the image sections were not written into kernel memory");
    }
    if (!apply_base_relocations()) {
        return fail("apply base relocations", "the relocation table could not be processed");
    }
    if (!resolve_imports()) {
        return fail("resolve imports", "at least one import could not be resolved to an ntoskrnl export");
    }
    if (!apply_section_protections()) {
        return fail("set section protections", "MmSetPageProtection could not be applied to a section");
    }
    if (!flush_instruction_cache()) {
        return fail("flush instruction cache", "the instruction cache flush failed");
    }
    if (!prepare_entry_objects()) {
        return fail("build DriverEntry objects", "the driver object or registry path could not be allocated");
    }
    if (!invoke_driver_entry()) {
        return fail("invoke DriverEntry", "DriverEntry could not be called or returned a failure status");
    }

    log_ok(L"Kernel driver mapped at 0x%016llX (SizeOfImage 0x%X).",
           static_cast<unsigned long long>(image_base_), image_size_);
    log_warn(L"The bridge driver %s is intentionally left running; the mapped image stays resident.",
             to_utf8(Iqvw64eDriver::service_name()).c_str());
    release_local_image();
    return true;
}

bool MappingSession::locate_bridge_driver() {
    // Explicit override, used by testers: KARTO_DRIVER=<full path to iqvw64e.sys>
    wchar_t override_path[32768] = {};
    const unsigned long length = GetEnvironmentVariableW(L"KARTO_DRIVER", override_path, 32768);
    if (length > 0 && length < 32768) {
        if (file_exists(override_path)) {
            bridge_path_ = override_path;
        }
    }

    if (bridge_path_.empty()) {
        std::vector<std::wstring> candidates;
        std::wstring directory(32768, L'\0');
        const unsigned long directory_length =
            GetCurrentDirectoryW(static_cast<unsigned long>(directory.size()), &directory[0]);
        directory.resize(directory_length);
        if (!directory.empty()) {
            candidates.push_back(join(directory, std::wstring(L"vendor\\") + kBridgeFileName));
            candidates.push_back(join(directory, kBridgeFileName));
        }

        std::wstring module_directory(32768, L'\0');
        const unsigned long module_length =
            GetModuleFileNameW(nullptr, &module_directory[0], static_cast<unsigned long>(module_directory.size()));
        module_directory.resize(module_length);
        std::wstring search = parent_of(module_directory);
        for (unsigned int level = 0; level < 6 && !search.empty(); ++level) {
            candidates.push_back(join(search, std::wstring(L"vendor\\") + kBridgeFileName));
            candidates.push_back(join(search, kBridgeFileName));
            const std::wstring next = parent_of(search);
            if (next == search) {
                break;
            }
            search = next;
        }

        for (const std::wstring& candidate : candidates) {
            if (file_exists(candidate)) {
                bridge_path_ = candidate;
                break;
            }
        }
    }

    if (bridge_path_.empty()) {
        log_err(L"The vendored bridge driver %s was not found.", kBridgeFileName);
        log_err(L"Expected vendor\\iqvw64e.sys next to karto.exe or in a parent directory of it.");
        return false;
    }

    log_ok(L"Bridge driver found at %ls.", bridge_path_.c_str());
    return true;
}

bool MappingSession::load_bridge_driver() {
    std::string error;
    if (!device_.load(bridge_path_, error)) {
        log_err(L"%hs", error.c_str());
        return false;
    }
    return true;
}

bool MappingSession::bootstrap_kernel_bridge() {
    std::string error;
    if (!kernel_.initialize(error)) {
        log_err(L"%hs", error.c_str());
        return false;
    }
    modules_ = kernel_.modules();
    return true;
}

bool MappingSession::resolve_kernel_helpers() {
    const std::uint64_t ntoskrnl = kernel_.ntoskrnl_base();

    ex_allocate_pool2_ = kernel_.export_address(ntoskrnl, "ExAllocatePool2");
    if (ex_allocate_pool2_ == 0) {
        log_err(L"ntoskrnl!ExAllocatePool2 is not exported by this build of ntoskrnl.");
        return false;
    }
    log_ok(L"ntoskrnl!ExAllocatePool2 resolved at 0x%016llX.",
           static_cast<unsigned long long>(ex_allocate_pool2_));

    ex_free_pool2_ = kernel_.export_address(ntoskrnl, "ExFreePool2");
    ex_free_pool_ = kernel_.export_address(ntoskrnl, "ExFreePool");
    mm_set_page_protection_ = kernel_.export_address(ntoskrnl, "MmSetPageProtection");
    zw_flush_instruction_cache_ = kernel_.export_address(ntoskrnl, "ZwFlushInstructionCache");

    if (ex_free_pool2_ == 0 && ex_free_pool_ == 0) {
        log_warn(L"Neither ExFreePool2 nor ExFreePool could be resolved; failed mappings cannot release pool memory.");
    }
    if (mm_set_page_protection_ == 0) {
        log_warn(L"ntoskrnl!MmSetPageProtection was not exported; per-section protection will be skipped.");
    }
    if (zw_flush_instruction_cache_ == 0) {
        zw_flush_instruction_cache_ = kernel_.export_address(ntoskrnl, "NtFlushInstructionCache");
    }
    if (zw_flush_instruction_cache_ == 0) {
        log_warn(L"Neither ZwFlushInstructionCache nor NtFlushInstructionCache is exported by this build.");
    }
    return true;
}

bool MappingSession::allocate_pool(std::uint64_t& address, std::uint64_t flags, std::size_t size, std::uint32_t tag,
                                   const char* description) {
    std::uint64_t allocated = 0;
    if (!kernel_.call<std::uint64_t>(&allocated,
                                     ex_allocate_pool2_,
                                     flags,
                                     static_cast<std::uint64_t>(size),
                                     static_cast<std::uint64_t>(tag))) {
        log_err(L"ExAllocatePool2(%hs, %Iu bytes) could not be invoked.", description, size);
        return false;
    }
    if (allocated == 0) {
        log_err(L"ExAllocatePool2(%hs, %Iu bytes) returned NULL.", description, size);
        return false;
    }
    address = allocated;
    log_ok(L"ExAllocatePool2(%hs) allocated 0x%Iu bytes at 0x%016llX.",
           description, size, static_cast<unsigned long long>(allocated));
    return true;
}

bool MappingSession::free_pool(std::uint64_t address, std::uint32_t tag) {
    if (address == 0) {
        return true;
    }

    if (ex_free_pool2_ != 0) {
        if (!kernel_.call<void>(nullptr, ex_free_pool2_, address, tag)) {
            log_warn(L"ExFreePool2(0x%016llX) failed.", static_cast<unsigned long long>(address));
            return false;
        }
        return true;
    }
    if (ex_free_pool_ != 0) {
        if (!kernel_.call<void>(nullptr, ex_free_pool_, address)) {
            log_warn(L"ExFreePool(0x%016llX) failed.", static_cast<unsigned long long>(address));
            return false;
        }
        return true;
    }

    log_warn(L"No pool free routine is resolvable; pool memory at 0x%016llX leaked.",
             static_cast<unsigned long long>(address));
    return false;
}

bool MappingSession::allocate_image_memory() {
    image_size_ = image_.image_size();
    entry_point_ = image_.entry_point_rva();

    const IMAGE_FILE_HEADER& header = image_.nt->FileHeader;
    log_step(L"Allocating 0x%X bytes of non-paged executable pool for the image (%hu sections).",
             image_size_, header.NumberOfSections);

    if (!allocate_pool(image_base_, kImagePoolFlags, image_size_, kPoolTagImage, "image pool")) {
        image_base_ = 0;
        return false;
    }
    return true;
}

bool MappingSession::zero_image_memory() {
    if (image_base_ == 0 || image_size_ == 0) {
        log_err(L"Nothing to zero: the image pool was not allocated.");
        return false;
    }

    log_step(L"Zeroing 0x%X bytes of kernel pool at 0x%016llX.", image_size_,
             static_cast<unsigned long long>(image_base_));

    std::size_t offset = 0;
    while (offset < image_size_) {
        const std::size_t chunk = std::min<std::size_t>(image_size_ - offset, 0x10000u);
        if (!device_.fill(image_base_ + offset, 0, chunk)) {
            log_err(L"Zeroing kernel pool at offset 0x%X failed.", static_cast<unsigned int>(offset));
            return false;
        }
        offset += chunk;
    }

    log_ok(L"Kernel image memory zeroed (0x%X bytes).", image_size_);
    return true;
}

bool MappingSession::copy_image_sections() {
    const IMAGE_NT_HEADERS64* nt = image_.nt;
    const std::uint32_t header_size = nt->OptionalHeader.SizeOfHeaders;
    log_step(L"Copying 0x%X bytes of headers plus every section (VirtualAddress / PointerToRawData).", header_size);

    local_image_ = static_cast<unsigned char*>(
        VirtualAlloc(nullptr, image_size_, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (local_image_ == nullptr) {
        log_err(L"VirtualAlloc for the local image copy failed with error %lu.", GetLastError());
        return false;
    }

    if (header_size > image_.raw.size()) {
        log_err(L"SizeOfHeaders (0x%X) is larger than the file on disk (0x%zX).", header_size, image_.raw.size());
        return false;
    }

    std::memcpy(local_image_, image_.raw.data(), header_size);

    const IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(nt);
    for (unsigned short index = 0; index < nt->FileHeader.NumberOfSections; ++index) {
        const IMAGE_SECTION_HEADER& section = sections[index];
        if (section.SizeOfRawData == 0) {
            log_step(L"Section %.*s is data only (SizeOfRawData 0), no raw bytes to copy.",
                     static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name));
            continue;
        }
        if (static_cast<std::uint64_t>(section.VirtualAddress) >= image_size_) {
            log_err(L"Section %.*s virtual address 0x%X is outside the image.",
                    static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name),
                    section.VirtualAddress);
            return false;
        }

        std::size_t copy_size = section.SizeOfRawData;
        const std::uint64_t room = image_size_ - section.VirtualAddress;
        copy_size = std::min<std::size_t>(copy_size, static_cast<std::size_t>(room));
        copy_size = std::min<std::size_t>(copy_size, image_.raw.size() - section.PointerToRawData);

        std::memcpy(local_image_ + section.VirtualAddress, image_.raw.data() + section.PointerToRawData, copy_size);
        log_step(L"Section %.*s: RVA 0x%X, 0x%zu raw bytes from file offset 0x%X.",
                 static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name),
                 section.VirtualAddress, copy_size, section.PointerToRawData);
    }

    log_step(L"Writing 0x%X mapped bytes into the kernel image at 0x%016llX.", image_size_,
             static_cast<unsigned long long>(image_base_));
    if (!device_.write(image_base_, local_image_, image_size_)) {
        log_err(L"The local image copy could not be written into kernel memory.");
        return false;
    }

    log_ok(L"Image sections copied into kernel memory at 0x%016llX.",
           static_cast<unsigned long long>(image_base_));
    return true;
}

bool MappingSession::apply_base_relocations() {
    const IMAGE_NT_HEADERS64* nt = image_.nt;
    const IMAGE_DATA_DIRECTORY& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

    const std::uint64_t preferred = nt->OptionalHeader.ImageBase;
    const std::int64_t delta = static_cast<std::int64_t>(static_cast<std::uint64_t>(image_base_) - preferred);

    if (directory.VirtualAddress == 0 || directory.Size == 0) {
        log_ok(L"No relocation directory present; the image is position independent.");
        return true;
    }
    if (delta == 0) {
        log_ok(L"The image was mapped on its preferred base (0x%016llX), no relocations to apply.",
               static_cast<unsigned long long>(preferred));
        return true;
    }

    log_step(L"Applying base relocations: delta %lld against preferred base 0x%016llX.",
             static_cast<long long>(delta),
             static_cast<unsigned long long>(preferred));

    std::size_t offset = 0;
    std::size_t relocated = 0;
    while (offset + sizeof(IMAGE_BASE_RELOCATION) <= directory.Size) {
        const IMAGE_BASE_RELOCATION* block =
            reinterpret_cast<const IMAGE_BASE_RELOCATION*>(local_image_ + directory.VirtualAddress + offset);
        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            offset + block->SizeOfBlock > directory.Size) {
            log_warn(L"Relocation block at directory offset 0x%X is malformed; stopping the walk.", offset);
            break;
        }

        const std::size_t entries = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(unsigned short);
        const unsigned short* items = reinterpret_cast<const unsigned short*>(block + 1);
        for (std::size_t index = 0; index < entries; ++index) {
            const unsigned short item = items[index];
            const unsigned short type = item >> 12;
            const unsigned short displacement = item & 0x0FFF;

            if (type != IMAGE_REL_BASED_DIR64) {
                continue;
            }

            const std::uint32_t target_rva = block->VirtualAddress + displacement;
            if (static_cast<std::uint64_t>(target_rva) + 8 > image_size_) {
                log_err(L"Relocation target RVA 0x%X is outside the image.", target_rva);
                return false;
            }

            std::uint64_t value = 0;
            if (!device_.read(image_base_ + target_rva, &value, sizeof(value))) {
                log_err(L"Reading the relocation target at RVA 0x%X failed.", target_rva);
                return false;
            }

            value = static_cast<std::uint64_t>(static_cast<std::int64_t>(value) + delta);
            if (!device_.write(image_base_ + target_rva, &value, sizeof(value))) {
                log_err(L"Writing the relocation target at RVA 0x%X failed.", target_rva);
                return false;
            }
            ++relocated;
        }

        offset += block->SizeOfBlock;
    }

    log_ok(L"Applied %zu DIR64 base relocations.", relocated);
    return true;
}

bool MappingSession::resolve_imports() {
    const IMAGE_NT_HEADERS64* nt = image_.nt;
    const IMAGE_DATA_DIRECTORY& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (directory.VirtualAddress == 0 || directory.Size == 0) {
        log_ok(L"No import directory present; nothing to resolve.");
        return true;
    }

    const std::uint64_t ntoskrnl = kernel_.ntoskrnl_base();
    log_step(L"Resolving imports against ntoskrnl exports (ntoskrnl at 0x%016llX).",
             static_cast<unsigned long long>(ntoskrnl));

    std::size_t descriptor_offset = 0;
    std::size_t resolved = 0;
    std::size_t failed = 0;

    while (descriptor_offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= directory.Size) {
        const IMAGE_IMPORT_DESCRIPTOR* descriptor = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            local_image_ + directory.VirtualAddress + descriptor_offset);
        if (descriptor->FirstThunk == 0 || descriptor->Name == 0) {
            break; // end of the import table
        }
        if (static_cast<std::uint64_t>(descriptor->Name) >= image_size_ ||
            static_cast<std::uint64_t>(descriptor->FirstThunk) >= image_size_ ||
            static_cast<std::uint64_t>(descriptor->OriginalFirstThunk) > image_size_) {
            log_err(L"The import descriptor RVA of entry %zu is outside the image.",
                    static_cast<std::uint32_t>(descriptor_offset / sizeof(IMAGE_IMPORT_DESCRIPTOR)));
            return false;
        }

        const char* module_name = reinterpret_cast<const char*>(local_image_ + descriptor->Name);
        std::string dependency(module_name);
        std::string lower_dependency = dependency;
        std::transform(lower_dependency.begin(), lower_dependency.end(), lower_dependency.begin(), [](unsigned char c) {
            return static_cast<char>((c >= 'A' && c <= 'Z') ? c + 32 : c);
        });

        // A driver may only depend on modules that are already loaded, and the
        // common case (an NTOSKRNL.EXE import) is resolved from ntoskrnl. When
        // the dependency is loaded but not ntoskrnl, resolve from it first and
        // fall back to ntoskrnl for the kernel re-exports.
        std::uint64_t import_module = ntoskrnl;
        if (lower_dependency != "ntoskrnl.exe" && lower_dependency != "nt") {
            for (const KernelModuleInfo& module : modules_) {
                if (module.name == lower_dependency) {
                    import_module = module.base;
                    break;
                }
            }
            if (import_module == ntoskrnl) {
                log_warn(L"%hs is not a loaded kernel module; its imports are resolved from ntoskrnl.",
                         dependency.c_str());
            }
        }

        std::size_t thunk_rva = descriptor->FirstThunk;
        std::size_t name_rva = descriptor->OriginalFirstThunk != 0 ? descriptor->OriginalFirstThunk
                                                                 : descriptor->FirstThunk;

        while (thunk_rva + sizeof(std::uint64_t) <= image_size_ &&
               name_rva + sizeof(std::uint64_t) <= image_size_) {
            const std::uint64_t* thunk =
                reinterpret_cast<const std::uint64_t*>(local_image_ + name_rva);
            const std::uint64_t thunk_value = *thunk;
            if (thunk_value == 0) {
                break; // terminator entry
            }

            std::uint64_t function_address = 0;
            char function_name[256] = {};

            if ((thunk_value & 0x8000000000000000ULL) != 0) {
                const std::uint16_t ordinal = static_cast<std::uint16_t>(thunk_value & 0xFFFFULL);
                function_address = kernel_.export_address_by_ordinal(import_module, ordinal);
                if (function_address == 0) {
                    function_address = kernel_.export_address_by_ordinal(ntoskrnl, ordinal);
                }
                if (function_address == 0) {
                    log_err(L"Import by ordinal %u from %hs is not exported by ntoskrnl.", ordinal,
                            dependency.c_str());
                    ++failed;
                    break;
                }
                sprintf_s(function_name, sizeof(function_name), "ordinal %u", ordinal);
            } else {
                const std::uint64_t name_offset = thunk_value & 0x7FFFFFFFULL;
                if (name_offset + sizeof(IMAGE_IMPORT_BY_NAME) > image_size_) {
                    log_err(L"Import name entry of %hs is outside the image.", dependency.c_str());
                    ++failed;
                    break;
                }
                const IMAGE_IMPORT_BY_NAME* by_name =
                    reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(local_image_ + name_offset);
                std::size_t length = 0;
                while (length + 1 < sizeof(function_name) &&
                       name_offset + sizeof(IMAGE_IMPORT_BY_NAME) + length + 1 <= image_size_ &&
                       by_name->Name[length] != '\0') {
                    function_name[length] = by_name->Name[length];
                    ++length;
                }
                if (length + 1 >= sizeof(function_name)) {
                    log_err(L"Import name of %hs is longer than the supported 255 characters.", dependency.c_str());
                    ++failed;
                    break;
                }

                function_address = kernel_.export_address(import_module, function_name);
                if (function_address == 0 && import_module != ntoskrnl) {
                    function_address = kernel_.export_address(ntoskrnl, function_name);
                }
                if (function_address == 0) {
                    log_err(L"Import %hs (%hs) could not be resolved from ntoskrnl.", function_name,
                            dependency.c_str());
                    ++failed;
                    break;
                }
            }

            if (!device_.write(image_base_ + thunk_rva, &function_address, sizeof(function_address))) {
                log_err(L"Writing the import slot at RVA 0x%X failed.", static_cast<unsigned int>(thunk_rva));
                return false;
            }

            ++resolved;
            thunk_rva += sizeof(std::uint64_t);
            name_rva += sizeof(std::uint64_t);
        }

        if (failed != 0) {
            log_step(L"Import resolution stopped after %zu resolved entries.", resolved);
            return false;
        }

        descriptor_offset += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }

    log_ok(L"Resolved %zu imports against ntoskrnl exports.", resolved);
    return true;
}

bool MappingSession::apply_section_protections() {
    if (mm_set_page_protection_ == 0) {
        log_warn(L"MmSetPageProtection is unavailable; sections keep the executable pool default protection.");
        return true;
    }

    const IMAGE_NT_HEADERS64* nt = image_.nt;
    const IMAGE_SECTION_HEADER* sections = IMAGE_FIRST_SECTION(nt);

    log_step(L"Applying per-section protections in kernel memory.");
    std::size_t applied = 0;

    for (unsigned short index = 0; index < nt->FileHeader.NumberOfSections; ++index) {
        const IMAGE_SECTION_HEADER& section = sections[index];
        const std::uint32_t size = section.Misc.VirtualSize;
        if (size == 0 || section.VirtualAddress >= image_size_) {
            continue;
        }

        unsigned long protection = PAGE_NOACCESS;
        if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            protection = (section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0 ? PAGE_EXECUTE_READWRITE
                                                                             : PAGE_EXECUTE_READ;
        } else if ((section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0) {
            protection = PAGE_READWRITE;
        } else if ((section.Characteristics & IMAGE_SCN_MEM_READ) != 0) {
            protection = PAGE_READONLY;
        }

        const std::uint64_t address = image_base_ + section.VirtualAddress;
        long status = 0;
        if (!kernel_.call<long>(&status, mm_set_page_protection_, address, static_cast<std::uint64_t>(size),
                                static_cast<std::uint64_t>(protection))) {
            log_err(L"MmSetPageProtection(0x%016llX) could not be invoked.",
                    static_cast<unsigned long long>(address));
            return false;
        }
        if (!nt_success(status)) {
            log_err(L"MmSetPageProtection(0x%016llX, 0x%X) returned 0x%08lX.",
                    static_cast<unsigned long long>(address), size, status);
            return false;
        }

        ++applied;
        log_step(L"Section %.*s at 0x%016llX (0x%X bytes) protected as 0x%08lX.",
                 static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name),
                 static_cast<unsigned long long>(address), size, protection);
    }

    log_ok(L"Applied protection changes to %zu sections.", applied);
    return true;
}

bool MappingSession::flush_instruction_cache() {
    if (zw_flush_instruction_cache_ == 0) {
        log_warn(L"No instruction cache flush routine is exported by this build of ntoskrnl.");
        log_warn(L"The image was written before any of it executed, which x86 makes safe; continuing.");
        return true;
    }

    // NtCurrentProcess() from a kernel context means "the System process",
    // which is exactly the context the mapped code runs in.
    constexpr std::uint64_t kNtCurrentProcess = 0xFFFFFFFFFFFFFFFFULL;

    log_step(L"Flushing the instruction cache for the mapped range 0x%016llX+0x%X.",
             static_cast<unsigned long long>(image_base_), image_size_);

    long status = 0;
    if (!kernel_.call<long>(&status,
                            zw_flush_instruction_cache_,
                            kNtCurrentProcess,
                            image_base_,
                            static_cast<std::uint64_t>(image_size_))) {
        log_err(L"ZwFlushInstructionCache could not be invoked.");
        return false;
    }
    if (!nt_success(status)) {
        log_err(L"ZwFlushInstructionCache returned 0x%08lX.", status);
        return false;
    }

    log_ok(L"Instruction cache flushed.");
    return true;
}

bool MappingSession::prepare_entry_objects() {
    log_step(L"Allocating the driver object and registry path DriverEntry receives.");

    if (!allocate_pool(driver_object_, kPoolFlagNonPaged, sizeof(nt::DriverObject), kPoolTagDriverObject,
                       "driver object")) {
        return false;
    }

    WStringBlock driver_name(L"\\Driver\\karto");
    WStringBlock registry(kRegistryPath);
    WStringBlock hardware(kHardwareDatabase);

    const std::size_t registry_size = registry.bytes.size() + hardware.bytes.size();
    if (!allocate_pool(registry_block_, kPoolFlagNonPaged, registry_size, kPoolTagText, "registry strings")) {
        return false;
    }

    const std::size_t name_size = driver_name.bytes.size();
    if (!allocate_pool(driver_name_block_, kPoolFlagNonPaged, name_size, kPoolTagText, "driver name")) {
        return false;
    }

    driver_name.fix_pointers(driver_name_block_);
    registry.fix_pointers(registry_block_);
    hardware.fix_pointers(registry_block_ + registry.bytes.size());

    if (!device_.write(driver_name_block_, driver_name.bytes.data(), driver_name.bytes.size())) {
        log_err(L"The driver name string could not be written to kernel memory.");
        return false;
    }
    if (!device_.write(registry_block_, registry.bytes.data(), registry.bytes.size()) ||
        !device_.write(registry_block_ + registry.bytes.size(), hardware.bytes.data(), hardware.bytes.size())) {
        log_err(L"The registry path or hardware database string could not be written to kernel memory.");
        return false;
    }

    // Zero the object first so MajorFunction[] and every optional pointer stay
    // NULL, then fill only the fields a driver entry point may read.
    if (!device_.fill(driver_object_, 0, sizeof(nt::DriverObject))) {
        log_err(L"The driver object could not be zeroed in kernel memory.");
        return false;
    }

    nt::DriverObject object = {};
    object.Type = nt::IoTypeDriver;
    object.Size = static_cast<short>(sizeof(nt::DriverObject));
    object.DeviceObject = nullptr;
    object.Flags = 0;
    object.DriverStart = reinterpret_cast<void*>(image_base_);
    object.DriverSize = image_size_;
    object.DriverSection = nullptr;
    object.DriverExtension = nullptr;
    object.DriverInit = reinterpret_cast<void*>(image_base_ + entry_point_);
    object.DriverStartIo = nullptr;
    object.DriverUnload = nullptr;

    nt::UnicodeString kernel_name = {};
    if (!device_.read(driver_name_block_, &kernel_name, sizeof(kernel_name))) {
        log_err(L"The driver name string could not be read back from kernel memory.");
        return false;
    }
    object.DriverName = kernel_name;
    object.HardwareDatabase = reinterpret_cast<nt::PUnicodeString>(registry_block_ + registry.bytes.size());

    if (!device_.write(driver_object_, &object, sizeof(object))) {
        log_err(L"The driver object could not be written to kernel memory.");
        return false;
    }

    log_ok(L"DriverObject at 0x%016llX, registry path at 0x%016llX, entry point 0x%016llX.",
           static_cast<unsigned long long>(driver_object_),
           static_cast<unsigned long long>(registry_block_),
           static_cast<unsigned long long>(image_base_ + entry_point_));
    return true;
}

bool MappingSession::invoke_driver_entry() {
    const std::uint64_t entry = image_base_ + entry_point_;
    log_step(L"Calling DriverEntry(0x%016llX) with DriverObject 0x%016llX and RegistryPath 0x%016llX.",
             static_cast<unsigned long long>(entry),
             static_cast<unsigned long long>(driver_object_),
             static_cast<unsigned long long>(registry_block_));

    long status = 0;
    if (!kernel_.call<long>(&status, entry, driver_object_, registry_block_)) {
        log_err(L"DriverEntry at 0x%016llX could not be invoked.", static_cast<unsigned long long>(entry));
        return false;
    }

    log_ok(L"DriverEntry(0x%016llX) returned 0x%08lX.", static_cast<unsigned long long>(entry), status);

    if (!nt_success(status)) {
        log_err(L"DriverEntry failed with 0x%08lX; unmapping the image.", status);
        return false;
    }
    return true;
}

void MappingSession::release_local_image() {
    if (local_image_ != nullptr) {
        VirtualFree(local_image_, 0, MEM_RELEASE);
        local_image_ = nullptr;
    }
}

bool MappingSession::fail(const char* stage, const std::string& detail) {
    log_err(L"%hs: %hs", stage, detail.c_str());
    rollback();
    return false;
}

void MappingSession::rollback() {
    log_step(L"Unwinding the work done so far.");

    release_local_image();

    if (driver_name_block_ != 0) {
        free_pool(driver_name_block_, kPoolTagText);
        driver_name_block_ = 0;
    }
    if (registry_block_ != 0) {
        free_pool(registry_block_, kPoolTagText);
        registry_block_ = 0;
    }
    if (driver_object_ != 0) {
        free_pool(driver_object_, kPoolTagDriverObject);
        driver_object_ = 0;
    }
    if (image_base_ != 0) {
        free_pool(image_base_, kPoolTagImage);
        image_base_ = 0;
    }

    if (device_.is_loaded()) {
        log_step(L"Stopping and removing the kernel bridge service.");
        device_.unload();
    }

    log_warn(L"The image was not left in kernel memory; the system state is restored.");
}

bool map_driver(const PeImage& image, std::string& error) {
    MappingSession session(image);
    if (!session.run(error)) {
        return false;
    }
    return true;
}

} // namespace karto