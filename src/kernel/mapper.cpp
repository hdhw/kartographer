#include "kernel/mapper.hpp"

#include "../compat/nt_types.hpp"
#include "../diag/diagnostics.hpp"
#include "../diag/log.hpp"
#include "../platform/bridge_driver.hpp"
#include "../platform/kernel_bridge.hpp"
#include "../text.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace karto::kernel {
namespace {

constexpr std::uint32_t kPoolTagImage = 'gaTK';
constexpr std::uint32_t kPoolTagDriverObject = 'otRD';
constexpr std::uint32_t kPoolTagText = 'srTK';
constexpr std::uint64_t kPoolFlagNonPagedExecute = 0x0000000000000080ULL;

// The image runs from kernel memory, so it needs the executable flavour.
constexpr std::uint64_t kImagePoolFlags = kPoolFlagNonPagedExecute;

// NtCurrentProcess() from a kernel context means "the System process", which is
// exactly the context the mapped code runs in.
constexpr std::uint64_t kNtCurrentProcess = 0xFFFFFFFFFFFFFFFFULL;

constexpr std::uint16_t kMaxImportNameLength = 255;

const wchar_t kRegistryPath[] = L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\karto";
const wchar_t kHardwareDatabase[] = L"\\Registry\\Machine\\Hardware\\DESCRIPTION\\System";

bool nt_success(long status) {
    return status >= 0;
}

bool file_exists(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    const unsigned long attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

// A wide string block that can be written to kernel memory: a UNICODE_STRING
// header immediately followed by the text. Buffer pointers are patched in once
// the kernel allocation address is known.
struct WStringBlock {
    std::vector<unsigned char> bytes;
    std::size_t text_offset = 0;
    std::size_t buffer_field_offset = 0;

    WStringBlock(const wchar_t* text) {
        const std::size_t text_length = wcslen(text);
        constexpr std::size_t header_size = sizeof(compat::UnicodeString);
        const std::size_t payload_offset = (header_size + 1u) & ~static_cast<std::size_t>(1);

        bytes.assign(payload_offset + (text_length + 1) * sizeof(wchar_t), 0);
        std::memcpy(bytes.data() + payload_offset, text, (text_length + 1) * sizeof(wchar_t));
        text_offset = payload_offset;

        auto* header = reinterpret_cast<compat::UnicodeString*>(bytes.data());
        header->Length = static_cast<unsigned short>(text_length * sizeof(wchar_t));
        header->MaximumLength = static_cast<unsigned short>((text_length + 1) * sizeof(wchar_t));
        header->Buffer = nullptr;

        buffer_field_offset = offsetof(compat::UnicodeString, Buffer);
    }

    void fix_pointers(std::uint64_t kernel_base) {
        *reinterpret_cast<wchar_t**>(bytes.data() + buffer_field_offset) =
            reinterpret_cast<wchar_t*>(kernel_base + text_offset);
    }
};

// RAII wrapper for the scratch copy of the image. The mapped image must be
// memory-safe to walk while we patch relocations and imports, and this buffer
// must never outlive the session.
class LocalImage {
public:
    ~LocalImage() {
        release();
    }

    bool acquire(std::uint32_t size, std::string& error) {
        release();
        if (size == 0) {
            error = "SizeOfImage is zero";
            return false;
        }
        buffer_ = static_cast<unsigned char*>(VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (buffer_ == nullptr) {
            error = "VirtualAlloc for the local image copy failed";
            return false;
        }
        std::memset(buffer_, 0, size);
        size_ = size;
        return true;
    }

    void release() {
        if (buffer_ != nullptr) {
            VirtualFree(buffer_, 0, MEM_RELEASE);
            buffer_ = nullptr;
            size_ = 0;
        }
    }

    unsigned char* data() const {
        return buffer_;
    }

    std::uint32_t size() const {
        return size_;
    }

    // True when [rva, rva + bytes) lies inside the scratch image.
    bool range(std::uint64_t rva, std::uint64_t bytes) const {
        if (buffer_ == nullptr) {
            return false;
        }
        return rva <= size_ && bytes <= size_ - rva;
    }

private:
    unsigned char* buffer_ = nullptr;
    std::uint32_t size_ = 0;
};

} // namespace

class MappingSession {
public:
    MappingSession(const pe::Image& image, const std::wstring& bridge_driver_path)
        : image_(image), bridge_driver_path_(bridge_driver_path) {
    }

    bool run(std::string& error);

private:
    // One function per stage of the documented sequence.
    bool locate_bridge_driver();
    bool register_driver_object();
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
                       const wchar_t* description, std::string& error);
    void free_pool(std::uint64_t address, std::uint32_t tag);
    void rollback();
    bool fail(const wchar_t* stage, const wchar_t* detail, std::string& error);

    const pe::Image& image_;
    std::wstring bridge_driver_path_;
    platform::BridgeDriver device_;
    platform::KernelBridge kernel_{device_};

    LocalImage local_image_;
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
    const IMAGE_FILE_HEADER& header = image_.nt()->FileHeader;
    const IMAGE_OPTIONAL_HEADER64& optional = image_.nt()->OptionalHeader;

    diag::info(L"image: %hu sections, SizeOfImage 0x%X, entry RVA 0x%X, preferred base 0x%016llX.",
               header.NumberOfSections, optional.SizeOfImage, optional.AddressOfEntryPoint,
               static_cast<unsigned long long>(optional.ImageBase));

    if (!diag::supports_pool_allocator_api(diag::query_operating_system())) {
        diag::warning(L"ExAllocatePool2 is unavailable on this Windows build (needs 2004 / build 19041 or newer).");
    }

    if (!locate_bridge_driver()) {
        return fail(L"locate kernel bridge", L"the vendored iqvw64e.sys could not be found", error);
    }
    if (!register_driver_object()) {
        return fail(L"load kernel bridge", L"iqvw64e.sys could not be registered and started", error);
    }
    if (!resolve_kernel_helpers()) {
        return fail(L"resolve kernel exports", L"the required ntoskrnl exports could not be resolved", error);
    }
    if (!allocate_image_memory()) {
        return fail(L"allocate non-paged pool", L"ExAllocatePool2 did not return usable kernel memory", error);
    }
    if (!zero_image_memory()) {
        return fail(L"zero image memory", L"the allocated kernel image could not be zeroed", error);
    }
    if (!copy_image_sections()) {
        return fail(L"copy image sections", L"the image sections were not written into kernel memory", error);
    }
    if (!apply_base_relocations()) {
        return fail(L"apply base relocations", L"the relocation table could not be processed", error);
    }
    if (!resolve_imports()) {
        return fail(L"resolve imports", L"at least one import could not be resolved to an ntoskrnl export", error);
    }
    if (!apply_section_protections()) {
        return fail(L"set section protections", L"MmSetPageProtection could not be applied to a section", error);
    }
    if (!flush_instruction_cache()) {
        return fail(L"flush instruction cache", L"the instruction cache flush failed", error);
    }
    if (!prepare_entry_objects()) {
        return fail(L"build DriverEntry objects", L"the driver object or registry path could not be allocated", error);
    }
    if (!invoke_driver_entry()) {
        return fail(L"invoke DriverEntry", L"DriverEntry could not be called or returned a failure status", error);
    }

    diag::success(L"kernel driver mapped at 0x%016llX (SizeOfImage 0x%X).",
                  static_cast<unsigned long long>(image_base_), image_size_);
    diag::warning(L"the bridge driver service is left running; the mapped image stays resident.");
    return true;
}

bool MappingSession::locate_bridge_driver() {
    diag::StageLogger stage("locate bridge driver");

    if (file_exists(bridge_driver_path_)) {
        diag::success(L"bridge driver found at %ls (from KARTO_DRIVER).", bridge_driver_path_.c_str());
        stage.complete();
        return true;
    }

    std::wstring search = diag::query_executable_path();
    for (unsigned int level = 0; level < 6 && !search.empty(); ++level) {
        for (const wchar_t* candidate_name : {L"vendor\\iqvw64e.sys", L"iqvw64e.sys"}) {
            const std::wstring candidate = text::join(text::parent_of(search), candidate_name);
            if (file_exists(candidate)) {
                diag::success(L"bridge driver found at %ls.", candidate.c_str());
                stage.complete();
                return true;
            }
        }
        const std::wstring next = text::parent_of(search);
        if (next == search) {
            break;
        }
        search = next;
    }

    diag::error(L"the vendored bridge driver vendor/iqvw64e.sys was not found next to karto.exe.");
    stage.failed();
    return false;
}

bool MappingSession::register_driver_object() {
    diag::StageLogger stage("register bridge driver service");

    std::string error;
    if (!device_.load(bridge_driver_path_, error)) {
        if (!error.empty()) {
            diag::error(L"%ls", text::to_wide(error).c_str());
        }
        stage.failed();
        return false;
    }

    stage.complete();
    return true;
}

bool MappingSession::resolve_kernel_helpers() {
    diag::StageLogger stage("resolve kernel exports");

    std::string error;
    if (!kernel_.initialize(error)) {
        if (!error.empty()) {
            diag::error(L"%ls", text::to_wide(error).c_str());
        }
        stage.failed();
        return false;
    }

    const std::uint64_t ntoskrnl = kernel_.ntoskrnl_base();

    ex_allocate_pool2_ = kernel_.export_address(ntoskrnl, "ExAllocatePool2");
    if (ex_allocate_pool2_ == 0) {
        diag::error(L"ntoskrnl!ExAllocatePool2 is not exported by this build of ntoskrnl.");
        diag::error(L"ExAllocatePool2 exists from Windows 10 2004 (build 19041) onwards.");
        stage.failed();
        return false;
    }

    ex_free_pool2_ = kernel_.export_address(ntoskrnl, "ExFreePool2");
    ex_free_pool_ = kernel_.export_address(ntoskrnl, "ExFreePool");
    mm_set_page_protection_ = kernel_.export_address(ntoskrnl, "MmSetPageProtection");
    zw_flush_instruction_cache_ = kernel_.export_address(ntoskrnl, "ZwFlushInstructionCache");
    if (zw_flush_instruction_cache_ == 0) {
        zw_flush_instruction_cache_ = kernel_.export_address(ntoskrnl, "NtFlushInstructionCache");
    }

    diag::info(L"ntoskrnl!ExAllocatePool2 resolved at 0x%016llX.",
               static_cast<unsigned long long>(ex_allocate_pool2_));
    if (ex_free_pool2_ == 0 && ex_free_pool_ == 0) {
        diag::warning(L"neither ExFreePool2 nor ExFreePool is exported; failed mappings leak pool memory.");
    }
    if (mm_set_page_protection_ == 0) {
        diag::warning(L"ntoskrnl!MmSetPageProtection is not exported; sections keep the pool default protection.");
    }
    if (zw_flush_instruction_cache_ == 0) {
        diag::warning(L"neither ZwFlushInstructionCache nor NtFlushInstructionCache is exported by this build.");
    }

    stage.complete();
    return true;
}

bool MappingSession::allocate_pool(std::uint64_t& address, std::uint64_t flags, std::size_t size, std::uint32_t tag,
                                   const wchar_t* description, std::string& error) {
    std::uint64_t allocated = 0;
    if (!kernel_.call<std::uint64_t>(&allocated, ex_allocate_pool2_, flags, static_cast<std::uint64_t>(size),
                                     static_cast<std::uint64_t>(tag))) {
        error = text::to_utf8(std::wstring(L"ExAllocatePool2 could not be invoked for ") + description);
        return false;
    }
    if (allocated == 0) {
        error = text::to_utf8(std::wstring(L"ExAllocatePool2 returned NULL for ") + description);
        return false;
    }
    address = allocated;
    diag::debug(L"ExAllocatePool2(%ls) allocated %Iu bytes at 0x%016llX.", description, size,
                static_cast<unsigned long long>(allocated));
    return true;
}

void MappingSession::free_pool(std::uint64_t address, std::uint32_t tag) {
    if (address == 0) {
        return;
    }

    if (ex_free_pool2_ != 0) {
        if (!kernel_.call<void>(nullptr, ex_free_pool2_, address, tag)) {
            diag::warning(L"ExFreePool2(0x%016llX) failed during unwind.",
                          static_cast<unsigned long long>(address));
        }
        return;
    }
    if (ex_free_pool_ != 0) {
        if (!kernel_.call<void>(nullptr, ex_free_pool_, address)) {
            diag::warning(L"ExFreePool(0x%016llX) failed during unwind.", static_cast<unsigned long long>(address));
        }
        return;
    }
    diag::warning(L"no pool free routine is resolvable; kernel memory at 0x%016llX leaked.",
                  static_cast<unsigned long long>(address));
}

bool MappingSession::allocate_image_memory() {
    diag::StageLogger stage("allocate non-paged pool");

    image_size_ = image_.image_size();
    entry_point_ = image_.entry_point_rva();

    std::string error;
    if (!allocate_pool(image_base_, kImagePoolFlags, image_size_, kPoolTagImage, L"image pool", error)) {
        diag::error(L"%ls (0x%X bytes requested)", text::to_wide(error).c_str(), image_size_);
        image_base_ = 0;
        stage.failed();
        return false;
    }

    diag::success(L"allocated 0x%X bytes of non-paged executable pool at 0x%016llX.",
                  image_size_, static_cast<unsigned long long>(image_base_));
    stage.complete();
    return true;
}

bool MappingSession::zero_image_memory() {
    diag::StageLogger stage("zero image memory");

    if (image_base_ == 0 || image_size_ == 0) {
        diag::error(L"nothing to zero: the image pool was not allocated.");
        stage.failed();
        return false;
    }

    std::size_t offset = 0;
    while (offset < image_size_) {
        const std::size_t chunk = std::min<std::size_t>(image_size_ - offset, 0x10000u);
        if (!device_.fill(image_base_ + offset, 0, chunk)) {
            diag::error(L"zeroing kernel pool at offset 0x%zX failed.", offset);
            stage.failed();
            return false;
        }
        offset += chunk;
    }

    diag::success(L"zeroed 0x%X bytes of kernel image memory.", image_size_);
    stage.complete();
    return true;
}

bool MappingSession::copy_image_sections() {
    diag::StageLogger stage("copy image sections");

    std::string error;
    if (!local_image_.acquire(image_size_, error)) {
        diag::error(L"%ls.", text::to_wide(error).c_str());
        stage.failed();
        return false;
    }

    const IMAGE_NT_HEADERS64* nt = image_.nt();
    const std::uint32_t header_size = nt->OptionalHeader.SizeOfHeaders;
    if (header_size > image_.file_size()) {
        diag::error(L"SizeOfHeaders 0x%X is larger than the file on disk (0x%zX).", header_size,
                    image_.file_size());
        stage.failed();
        return false;
    }

    std::memcpy(local_image_.data(), image_.raw().data(), header_size);

    const IMAGE_SECTION_HEADER* sections = image_.sections();
    for (std::uint16_t index = 0; index < image_.section_count(); ++index) {
        const IMAGE_SECTION_HEADER& section = sections[index];
        if (section.SizeOfRawData == 0) {
            diag::debug(L"section %.*s carries no raw data (uninitialised).",
                        static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name));
            continue;
        }
        if (static_cast<std::uint64_t>(section.VirtualAddress) >= image_size_) {
            diag::error(L"section %.*s VirtualAddress 0x%X is outside the image.",
                        static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name),
                        section.VirtualAddress);
            stage.failed();
            return false;
        }

        std::size_t copy_size = section.SizeOfRawData;
        const std::uint64_t room = image_size_ - section.VirtualAddress;
        copy_size = std::min<std::size_t>(copy_size, static_cast<std::size_t>(room));
        copy_size = std::min<std::size_t>(copy_size, image_.file_size() - section.PointerToRawData);

        if (!local_image_.range(section.VirtualAddress, copy_size)) {
            diag::error(L"section %.*s would write outside the image bounds.",
                        static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name));
            stage.failed();
            return false;
        }

        std::memcpy(local_image_.data() + section.VirtualAddress, image_.raw().data() + section.PointerToRawData,
                    copy_size);
        diag::info(L"section %.*s: RVA 0x%08X, 0x%zX raw bytes from file offset 0x%X.",
                   static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name),
                   section.VirtualAddress, copy_size, section.PointerToRawData);
    }

    diag::info(L"writing 0x%X mapped bytes into the kernel image at 0x%016llX.", image_size_,
               static_cast<unsigned long long>(image_base_));
    if (!device_.write(image_base_, local_image_.data(), image_size_)) {
        diag::error(L"the local image copy could not be written into kernel memory.");
        stage.failed();
        return false;
    }

    diag::success(L"headers and every section copied into kernel memory at 0x%016llX.",
                  static_cast<unsigned long long>(image_base_));
    stage.complete();
    return true;
}

bool MappingSession::apply_base_relocations() {
    diag::StageLogger stage("apply base relocations");

    const std::uint64_t preferred = image_.preferred_base();
    const std::int64_t delta = static_cast<std::int64_t>(static_cast<std::uint64_t>(image_base_) - preferred);
    const std::uint32_t rva = image_.directory_rva(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    const std::uint32_t directory_size = image_.directory_size(IMAGE_DIRECTORY_ENTRY_BASERELOC);

    if (rva == 0 || directory_size == 0) {
        diag::info(L"no relocation directory present; the image is position independent.");
        stage.complete();
        return true;
    }
    if (!local_image_.range(rva, directory_size)) {
        diag::error(L"the relocation directory (RVA 0x%X, size 0x%X) is outside the image.", rva, directory_size);
        stage.failed();
        return false;
    }
    if (delta == 0) {
        diag::info(L"the image was mapped on its preferred base 0x%016llX; no relocations to apply.",
                   static_cast<unsigned long long>(preferred));
        stage.complete();
        return true;
    }

    diag::info(L"applying DIR64 relocations with delta %lld against preferred base 0x%016llX.",
               static_cast<long long>(delta), static_cast<unsigned long long>(preferred));

    std::size_t offset = 0;
    std::size_t relocated = 0;
    while (offset + sizeof(IMAGE_BASE_RELOCATION) <= directory_size) {
        const IMAGE_BASE_RELOCATION* block =
            reinterpret_cast<const IMAGE_BASE_RELOCATION*>(local_image_.data() + rva + offset);

        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            offset + block->SizeOfBlock > directory_size) {
            diag::warning(L"relocation block at directory offset 0x%zX is malformed; stopping the walk.", offset);
            break;
        }

        const std::size_t entries = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(unsigned short);
        const unsigned short* items = reinterpret_cast<const unsigned short*>(block + 1);
        if (!local_image_.range(rva + offset + sizeof(IMAGE_BASE_RELOCATION), entries * sizeof(unsigned short))) {
            diag::warning(L"relocation entries at directory offset 0x%zX are outside the image.", offset);
            break;
        }

        for (std::size_t index = 0; index < entries; ++index) {
            const unsigned short item = items[index];
            const unsigned short type = static_cast<unsigned short>(item >> 12);
            const unsigned short displacement = static_cast<unsigned short>(item & 0x0FFF);

            if (type != IMAGE_REL_BASED_DIR64) {
                continue;
            }

            const std::uint32_t target_rva = block->VirtualAddress + displacement;
            if (!image_.range_in_image(target_rva, sizeof(std::uint64_t))) {
                diag::error(L"relocation target RVA 0x%X is outside the image.", target_rva);
                stage.failed();
                return false;
            }

            std::uint64_t value = 0;
            if (!device_.read(image_base_ + target_rva, &value, sizeof(value))) {
                diag::error(L"reading the relocation target at RVA 0x%X failed.", target_rva);
                stage.failed();
                return false;
            }

            value = static_cast<std::uint64_t>(static_cast<std::int64_t>(value) + delta);
            if (!device_.write(image_base_ + target_rva, &value, sizeof(value))) {
                diag::error(L"writing the relocation target at RVA 0x%X failed.", target_rva);
                stage.failed();
                return false;
            }
            ++relocated;
        }

        offset += block->SizeOfBlock;
    }

    diag::success(L"applied %Iu DIR64 base relocations.", relocated);
    stage.complete();
    return true;
}

bool MappingSession::resolve_imports() {
    diag::StageLogger stage("resolve imports against ntoskrnl exports");

    const std::uint32_t rva = image_.directory_rva(IMAGE_DIRECTORY_ENTRY_IMPORT);
    const std::uint32_t directory_size = image_.directory_size(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (rva == 0 || directory_size == 0) {
        diag::info(L"no import directory present; nothing to resolve.");
        stage.complete();
        return true;
    }
    if (!local_image_.range(rva, directory_size)) {
        diag::error(L"the import directory (RVA 0x%X, size 0x%X) is outside the image.", rva, directory_size);
        stage.failed();
        return false;
    }

    const std::uint64_t ntoskrnl = kernel_.ntoskrnl_base();
    diag::info(L"resolving imports against ntoskrnl exports (ntoskrnl at 0x%016llX).",
               static_cast<unsigned long long>(ntoskrnl));

    std::size_t descriptor_offset = 0;
    std::size_t resolved = 0;
    std::size_t failures = 0;

    while (descriptor_offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= directory_size) {
        const IMAGE_IMPORT_DESCRIPTOR* descriptor = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            local_image_.data() + rva + descriptor_offset);
        if (descriptor->FirstThunk == 0 && descriptor->Name == 0) {
            break; // end of the import table
        }
        if (!image_.range_in_image(descriptor->Name, 1) ||
            !image_.range_in_image(descriptor->FirstThunk, sizeof(std::uint64_t)) ||
            !image_.range_in_image(descriptor->OriginalFirstThunk, sizeof(std::uint64_t))) {
            diag::error(L"import descriptor %Iu has RVA fields outside the image.",
                        descriptor_offset / sizeof(IMAGE_IMPORT_DESCRIPTOR));
            stage.failed();
            return false;
        }

        const char* module_name_pointer = reinterpret_cast<const char*>(local_image_.data() + descriptor->Name);
        char module_name_buffer[64] = {};
        std::size_t module_name_length = 0;
        while (module_name_length + 1 < sizeof(module_name_buffer) &&
               image_.range_in_image(descriptor->Name + module_name_length, 1) &&
               module_name_pointer[module_name_length] != '\0') {
            module_name_buffer[module_name_length] = module_name_pointer[module_name_length];
            ++module_name_length;
        }
        module_name_buffer[module_name_length] = '\0';
        const std::string dependency(module_name_buffer);

        // A driver may only depend on modules that are already loaded; the
        // common case (an NTOSKRNL.EXE import) resolves from ntoskrnl. For
        // another loaded kernel module, resolve there first and fall back to
        // ntoskrnl for the kernel re-exports.
        std::uint64_t import_module = ntoskrnl;
        if (!text::equals_ignore_case(dependency, "ntoskrnl.exe") && !text::equals_ignore_case(dependency, "nt")) {
            import_module = kernel_.module_base(dependency);
            if (import_module == 0) {
                diag::warning(L"%hs is not a loaded kernel module; resolving its imports from ntoskrnl.",
                              dependency.c_str());
                import_module = ntoskrnl;
            }
        }

        std::size_t thunk_rva = descriptor->FirstThunk;
        std::size_t name_rva =
            descriptor->OriginalFirstThunk != 0 ? descriptor->OriginalFirstThunk : descriptor->FirstThunk;

        while (image_.range_in_image(thunk_rva, sizeof(std::uint64_t)) &&
               image_.range_in_image(name_rva, sizeof(std::uint64_t))) {
            const std::uint64_t thunk_value =
                *reinterpret_cast<const std::uint64_t*>(local_image_.data() + name_rva);
            if (thunk_value == 0) {
                break; // terminator entry
            }

            std::uint64_t function_address = 0;
            char function_name[kMaxImportNameLength + 1] = {};

            if ((thunk_value & 0x8000000000000000ULL) != 0) {
                const std::uint16_t ordinal = static_cast<std::uint16_t>(thunk_value & 0xFFFFULL);
                function_address = kernel_.export_address_by_ordinal(import_module, ordinal);
                if (function_address == 0) {
                    function_address = kernel_.export_address_by_ordinal(ntoskrnl, ordinal);
                }
                if (function_address == 0) {
                    diag::error(L"import by ordinal %u from %hs is not exported by the kernel.", ordinal,
                                dependency.c_str());
                    ++failures;
                    break;
                }
                sprintf_s(function_name, sizeof(function_name), "ordinal %u", ordinal);
            } else {
                const std::uint64_t name_offset = thunk_value & 0x7FFFFFFFULL;
                if (!image_.range_in_image(name_offset, sizeof(unsigned short))) {
                    diag::error(L"the import name entry of %hs is outside the image.", dependency.c_str());
                    ++failures;
                    break;
                }

                const char* name_pointer = reinterpret_cast<const char*>(local_image_.data() + name_offset + 2);
                std::size_t length = 0;
                while (length + 1 < sizeof(function_name) &&
                       image_.range_in_image(name_offset + 2 + length, 1) && name_pointer[length] != '\0') {
                    function_name[length] = name_pointer[length];
                    ++length;
                }
                if (length + 1 >= sizeof(function_name)) {
                    diag::error(L"an import name of %hs exceeds %u characters.", dependency.c_str(),
                                kMaxImportNameLength);
                    ++failures;
                    break;
                }

                function_address = kernel_.export_address(import_module, function_name);
                if (function_address == 0 && import_module != ntoskrnl) {
                    function_address = kernel_.export_address(ntoskrnl, function_name);
                }
                if (function_address == 0) {
                    diag::error(L"import %hs (%hs) could not be resolved from ntoskrnl.", function_name,
                                dependency.c_str());
                    ++failures;
                    break;
                }
            }

            if (!device_.write(image_base_ + thunk_rva, &function_address, sizeof(function_address))) {
                diag::error(L"writing the import slot at RVA 0x%zX failed.", thunk_rva);
                stage.failed();
                return false;
            }

            ++resolved;
            thunk_rva += sizeof(std::uint64_t);
            name_rva += sizeof(std::uint64_t);
        }

        if (failures != 0) {
            stage.failed();
            return false;
        }

        descriptor_offset += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }

    diag::success(L"resolved %Iu imports against ntoskrnl exports.", resolved);
    stage.complete();
    return true;
}

bool MappingSession::apply_section_protections() {
    diag::StageLogger stage("set section protections");

    if (mm_set_page_protection_ == 0) {
        diag::warning(L"MmSetPageProtection is unavailable; sections keep the executable pool default protection.");
        stage.complete();
        return true;
    }

    const IMAGE_SECTION_HEADER* sections = image_.sections();
    std::size_t applied = 0;

    for (std::uint16_t index = 0; index < image_.section_count(); ++index) {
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
            diag::error(L"MmSetPageProtection(0x%016llX) could not be invoked.",
                        static_cast<unsigned long long>(address));
            stage.failed();
            return false;
        }
        if (!nt_success(status)) {
            diag::error(L"MmSetPageProtection(0x%016llX, 0x%X) returned %ls.",
                        static_cast<unsigned long long>(address), size, diag::describe_ntstatus(status).c_str());
            stage.failed();
            return false;
        }

        ++applied;
        diag::info(L"section %.*s at 0x%016llX (0x%X bytes) protected as 0x%08lX.",
                   static_cast<int>(sizeof(section.Name)), reinterpret_cast<const char*>(section.Name),
                   static_cast<unsigned long long>(address), size, protection);
    }

    diag::success(L"applied protection changes to %Iu sections.", applied);
    stage.complete();
    return true;
}

bool MappingSession::flush_instruction_cache() {
    diag::StageLogger stage("flush instruction cache");

    if (zw_flush_instruction_cache_ == 0) {
        diag::warning(L"no instruction cache flush routine is exported by this build of ntoskrnl.");
        diag::warning(L"the image was written before any of it executed, which x86 makes safe; continuing.");
        stage.complete();
        return true;
    }

    diag::info(L"flushing the instruction cache for the mapped range 0x%016llX+0x%X.",
               static_cast<unsigned long long>(image_base_), image_size_);

    long status = 0;
    if (!kernel_.call<long>(&status, zw_flush_instruction_cache_, kNtCurrentProcess, image_base_,
                            static_cast<std::uint64_t>(image_size_))) {
        diag::error(L"ZwFlushInstructionCache could not be invoked.");
        stage.failed();
        return false;
    }
    if (!nt_success(status)) {
        diag::error(L"ZwFlushInstructionCache returned %ls.", diag::describe_ntstatus(status).c_str());
        stage.failed();
        return false;
    }

    diag::success(L"instruction cache flushed.");
    stage.complete();
    return true;
}

bool MappingSession::prepare_entry_objects() {
    diag::StageLogger stage("build DriverEntry objects");

    std::string error;
    if (!allocate_pool(driver_object_, compat::PoolFlagNonPaged, sizeof(compat::DriverObject),
                       kPoolTagDriverObject, L"driver object", error)) {
        diag::error(L"%ls", text::to_wide(error).c_str());
        stage.failed();
        return false;
    }

    WStringBlock driver_name(L"\\Driver\\karto");
    WStringBlock registry(kRegistryPath);
    WStringBlock hardware(kHardwareDatabase);

    const std::size_t registry_size = registry.bytes.size() + hardware.bytes.size();
    if (!allocate_pool(registry_block_, compat::PoolFlagNonPaged, registry_size, kPoolTagText, L"registry strings",
                       error)) {
        diag::error(L"%ls", text::to_wide(error).c_str());
        stage.failed();
        return false;
    }
    if (!allocate_pool(driver_name_block_, compat::PoolFlagNonPaged, driver_name.bytes.size(), kPoolTagText,
                       L"driver name", error)) {
        diag::error(L"%ls", text::to_wide(error).c_str());
        stage.failed();
        return false;
    }

    driver_name.fix_pointers(driver_name_block_);
    registry.fix_pointers(registry_block_);
    hardware.fix_pointers(registry_block_ + registry.bytes.size());

    if (!device_.write(driver_name_block_, driver_name.bytes.data(), driver_name.bytes.size())) {
        diag::error(L"the driver name string could not be written to kernel memory.");
        stage.failed();
        return false;
    }
    if (!device_.write(registry_block_, registry.bytes.data(), registry.bytes.size()) ||
        !device_.write(registry_block_ + registry.bytes.size(), hardware.bytes.data(), hardware.bytes.size())) {
        diag::error(L"the registry path or hardware database string could not be written to kernel memory.");
        stage.failed();
        return false;
    }

    // Zero the object first so MajorFunction[] and every optional pointer stay
    // NULL, then fill only the fields a driver entry point may read.
    if (!device_.fill(driver_object_, 0, sizeof(compat::DriverObject))) {
        diag::error(L"the driver object could not be zeroed in kernel memory.");
        stage.failed();
        return false;
    }

    compat::DriverObject object = {};
    object.Type = compat::IoTypeDriver;
    object.Size = static_cast<short>(sizeof(compat::DriverObject));
    object.DeviceObject = nullptr;
    object.Flags = 0;
    object.DriverStart = reinterpret_cast<void*>(image_base_);
    object.DriverSize = image_size_;
    object.DriverSection = nullptr;
    object.DriverExtension = nullptr;
    object.DriverInit = reinterpret_cast<void*>(image_base_ + entry_point_);
    object.DriverStartIo = nullptr;
    object.DriverUnload = nullptr;

    compat::UnicodeString kernel_name = {};
    if (!device_.read(driver_name_block_, &kernel_name, sizeof(kernel_name))) {
        diag::error(L"the driver name string could not be read back from kernel memory.");
        stage.failed();
        return false;
    }
    object.DriverName = kernel_name;
    object.HardwareDatabase = reinterpret_cast<compat::PUnicodeString>(registry_block_ + registry.bytes.size());

    if (!device_.write(driver_object_, &object, sizeof(object))) {
        diag::error(L"the driver object could not be written to kernel memory.");
        stage.failed();
        return false;
    }

    diag::success(L"DriverObject at 0x%016llX, registry path at 0x%016llX, entry point 0x%016llX.",
                  static_cast<unsigned long long>(driver_object_),
                  static_cast<unsigned long long>(registry_block_),
                  static_cast<unsigned long long>(image_base_ + entry_point_));
    stage.complete();
    return true;
}

bool MappingSession::invoke_driver_entry() {
    diag::StageLogger stage("invoke DriverEntry");

    const std::uint64_t entry = image_base_ + entry_point_;
    diag::info(L"calling DriverEntry(0x%016llX) with DriverObject 0x%016llX and RegistryPath 0x%016llX.",
               static_cast<unsigned long long>(entry),
               static_cast<unsigned long long>(driver_object_),
               static_cast<unsigned long long>(registry_block_));

    long status = 0;
    if (!kernel_.call<long>(&status, entry, driver_object_, registry_block_)) {
        diag::error(L"DriverEntry at 0x%016llX could not be invoked.", static_cast<unsigned long long>(entry));
        stage.failed();
        return false;
    }

    if (!nt_success(status)) {
        diag::error(L"DriverEntry(0x%016llX) returned %ls; unmapping the image.",
                    static_cast<unsigned long long>(entry), diag::describe_ntstatus(status).c_str());
        stage.failed();
        return false;
    }

    diag::success(L"DriverEntry(0x%016llX) returned %ls.", static_cast<unsigned long long>(entry),
                  diag::describe_ntstatus(status).c_str());
    stage.complete();
    return true;
}

bool MappingSession::fail(const wchar_t* stage, const wchar_t* detail, std::string& error) {
    diag::error(L"stage '%ls' failed: %ls", stage, detail);
    rollback();
    error = text::to_utf8(std::wstring(L"stage '") + stage + L"' failed: " + detail);
    return false;
}

void MappingSession::rollback() {
    diag::info(L"unwinding the work done so far.");

    local_image_.release();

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
        diag::info(L"stopping and removing the kernel bridge service.");
        device_.unload();
    }

    diag::warning(L"the image was not left in kernel memory; system state is restored.");
}

bool map_driver(const pe::Image& image, const std::wstring& bridge_driver_path, std::string& error) {
    MappingSession session(image, bridge_driver_path);
    return session.run(error);
}

} // namespace karto::kernel