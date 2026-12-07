# Kartographer (`karto.exe`)

A minimal Windows x64 console application that **manually maps** an unsigned
kernel driver (`.sys`) into non-paged pool instead of registering it through the
Service Control Manager.

Kartographer takes a driver image, validates it, gains a kernel read/write
primitive from a signed vulnerable driver, and then performs the loader's work
itself: allocate pool, zero it, copy the PE sections, apply base relocations,
resolve imports against ntoskrnl, protect sections, flush the instruction cache
and call `DriverEntry(DriverObject, RegistryPath)` inside the System process.

Written for **x64 Windows 10/11, MSVC + CMake, no third-party dependencies**.

---

## How it works

```
karto.exe  (user mode, relaunched elevated)
   │
   ├─ validate the PE ....................... refuse garbage before touching memory
   ├─ register + start vendor/iqvw64e.sys .... SCM, kernel driver service
   ├─ \Device\Nal ............................ IOCTL 0x80862007 read/write primitive
   ├─ NtQuerySystemInformation .............. locate ntoskrnl, enumerate modules
   ├─ parse ntoskrnl export table ........... resolve ExAllocatePool2, MmSetPageProtection, ...
   ├─ ntoskrnl!NtAddAtom = "mov rax, imm; jmp rax"
   │                                    + call ntdll!NtAddAtom  →  arbitrary kernel call
   └─ the map sequence (one logged stage at a time)
```

The kernel primitive is the *bridge driver* `iqvw64e.sys`. Its IOCTL handler
(`case 0x33` of IOCTL `0x80862007`) copies `length` bytes from a caller
supplied `source` to a caller supplied `destination` without validating either
address, so with an open handle on `\\.\Nal` we can read and write any kernel
address. Read-only kernel pages are reached by translating the virtual address
(`case 0x25`), `MmMapIoSpace`-ing the physical page (`case 0x19`), writing, then
unmapping (`case 0x1A`).

The call primitive temporarily replaces the first twelve bytes of
`ntoskrnl!NtAddAtom` with `mov rax, <target>; jmp rax` and then calls
`ntdll!NtAddAtom` from user mode, which executes that stub in the System
context with the arguments we place in `rcx, rdx, r8, r9`. The original bytes
are always restored by an RAII guard, including on failure paths.

### The mapping sequence, in order

| # | Stage | What happens |
|---|-------|--------------|
| 1 | Validate image | DOS/NT headers, `Machine == AMD64`, `EXECUTABLE_IMAGE`, `Subsystem == NATIVE`, `SizeOfImage`, per-section bounds, entry point range |
| 2 | Load bridge driver | Create/start the SCM service for `vendor/iqvw64e.sys`, open `\\.\Nal` |
| 3 | Bootstrap primitive | Enumerate kernel modules, locate `ntoskrnl`, install the `NtAddAtom` call bridge |
| 4 | Resolve helpers | `ExAllocatePool2`, `ExFreePool2`/`ExFreePool`, `MmSetPageProtection`, `ZwFlushInstructionCache` |
| 5 | Allocate pool | `ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTABLE, SizeOfImage, 'gaTK')` |
| 6 | Zero pool | Every byte of the image region zeroed explicitly |
| 7 | Copy sections | Headers, then each section at `VirtualAddress` from `PointerToRawData`, honoring `SizeOfRawData`/`VirtualSize` |
| 8 | Relocations | `IMAGE_DIRECTORY_ENTRY_BASERELOC`, `IMAGE_REL_BASED_DIR64` entries only, delta = mapped base − preferred base |
| 9 | Imports | `IMAGE_DIRECTORY_ENTRY_IMPORT`, by name or by ordinal, resolved from ntoskrnl exports (or the actual loaded module, falling back to ntoskrnl) |
| 10 | Protections | Per-section `MmSetPageProtection` (`PAGE_EXECUTE_READ*`, `PAGE_READONLY`, `PAGE_READWRITE`) |
| 11 | Instruction cache | `ZwFlushInstructionCache(NtCurrentProcess, base, size)` |
| 12 | Entry objects | `DRIVER_OBJECT` (zeroed, with `DriverName`, `HardwareDatabase`, `MajorFunction[]`) and `RegistryPath` allocated in kernel memory |
| 13 | `DriverEntry` | `DriverEntry(DriverObject, RegistryPath)` invoked via the call bridge; the returned NTSTATUS is reported |

Every stage logs its start and completion. A failure logs `[-] <stage>: <reason>`
and then unwinds what was created: pool allocations are freed, the bridge service
is stopped and deleted, and no half-written image is left in kernel memory.

---

## Source layout

| Path | Responsibility |
|------|----------------|
| `src/app/` | Application: `main.cpp`, configuration (`config.*`), self-elevation (`elevate.*`), flow (`application.*`) |
| `src/pe/` | PE parser (`image.*`) and validation (`validate.*`) — no kernel dependencies |
| `src/diag/` | Diagnostics: logging (`log.*`) and environment reporting (`diagnostics.*`) |
| `src/platform/` | Windows API layer: the bridge driver (`bridge_driver.*`) and the kernel bridge (`kernel_bridge.*`) |
| `src/kernel/` | The manual map orchestration — the only code path that touches the kernel |
| `src/selftest/` | The offline test suite: framework, PE fixtures and the cases |
| `src/compat/` | Kernel-side ABI mirrors (`nt_types.hpp`) |
| `src/text.*` | Shared, dependency-free text helpers |

Privileged behaviour is confined to `src/platform` and `src/kernel`; the PE,
diagnostic, configuration and application modules never touch a driver.

## Build

Requirements:

* Windows 10/11 x64
* Visual Studio 2022 (BuildTools are enough) with the C++ workload
* Windows 10 SDK (10.0.26100 is what the presets default to; newer works)
* CMake 3.21+

```bat
cmake --preset release
cmake --build --preset release
```

Output: `build/release/Release/karto.exe` plus `karto_tests.exe`.
Debug builds work the same way (`cmake --preset debug`).

Both configurations are **warning-clean at `/W4`** with `/permissive-
/Zc:__cplusplus /EHsc /sdl`, and link with `/NXCOMPAT /DYNAMICBASE /GUARD:CF`.

> **No WDK installation is required.** The WDK km headers (`ntddk.h` and
> friends) cannot be compiled cleanly from a user-mode translation unit at `/W4`
> without mass warning suppression, so the few kernel layouts the mapper needs
> (`UNICODE_STRING`, `DRIVER_OBJECT`, `POOL_FLAGS`, `_RTL_PROCESS_MODULE_…`) are
> mirrored field-for-field in `src/compat/nt_types.hpp` with the WDK layout as
> the source of truth.

## Usage

Drag a `.sys` onto `karto.exe`, or type/drop a path into the running console:

```bat
build\release\Release\karto.exe C:\path\to\driver.sys
build\release\Release\karto.exe "C:\path with spaces\driver.sys"
build\release\Release\karto.exe              :: prompts for the path
build\release\Release\karto.exe --self-test  :: offline checks, touches nothing
```

`karto.exe` relaunches itself elevated through `ShellExecuteEx(runas)` and waits
for the elevated instance, propagating its exit code, so a single UAC prompt is
the only interaction needed. If elevation is declined, the tool prints the reason
and exits with code 2.

Because mapping executes kernel code, an unelevated or scripted run must confirm
the operation unless `--yes` is given.

### Options

| Switch | Effect |
|--------|--------|
| `--yes` | Skip the confirmation gate before privileged work |
| `--verbose`, `-v` | Diagnostic logging: level tokens, operation id, stage timings |
| `--no-elevate` | Never relaunch elevated (fails cleanly when unelevated) |
| `--no-pause` | Do not wait for Enter before closing the console |
| `--self-test` | Offline environment and PE validation checks |
| `--help`, `-h` | Show usage |

### Environment

`KARTO_YES=1`, `KARTO_NO_ELEVATE=1`, `KARTO_NO_PAUSE=1` mirror the flags;
`KARTO_LOG_LEVEL=DEBUG|INFO|SUCCESS|WARN|ERROR` mirrors `--verbose`;
`KARTO_DRIVER=<path>` selects the bridge driver instead of `vendor/iqvw64e.sys`.

## Logging

Every line comes from one implementation in `src/diag/log.cpp`.

* Default mode keeps the project's historical markers: `[*]` INFO, `[+]`
  SUCCESS, `[!]` WARNING, `[-]` ERROR.
* Diagnostic mode (`--verbose` / `KARTO_LOG_LEVEL=DEBUG`) prepends the level
  token (`[INFO]`, `[SUCCESS]`, `[WARN]`, `[ERROR]`, `[DEBUG]`), the per-run
  operation identifier (`op=Karto-<utc timestamp>-<pid>-<nonce>`) and, through
  the stage logger, the stage name and elapsed time.
* Windows error codes are formatted with `FormatMessageW` and carry the numeric
  code, e.g. `(error 5)`.
* No image bytes, kernel memory contents or registry contents are ever logged;
  only paths, sizes and status values are.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Image mapped, `DriverEntry` returned an NTSTATUS success value |
| 1 | Validation, mapping or input error (the failing stage is printed with `[-]`) |
| 2 | Elevation was required but could not be obtained (UAC declined, `ShellExecuteEx` failed) |
| 3 | `--self-test` found blocking environment problems or failing tests |

## Tests

```bat
ctest --preset release --test-dir build/release
build\release\Release\karto_tests.exe
karto.exe --self-test
```

`karto_tests.exe` and `karto --self-test` run the same 45 cases:

* **Valid PE images** — a synthetic x64 native driver image is accepted, and
  realistic driver characteristics (0x0022, no `IMAGE_FILE_DLL`) are a warning,
  not a rejection.
* **Invalid PE images** — bad DOS magic, missing PE signature, `e_lfanew` out of
  range, wrong architecture, wrong subsystem, missing `IMAGE_FILE_EXECUTABLE_IMAGE`,
  entry point zero or outside the image, data directory outside the image.
* **Truncated files** — every truncation point is refused with a reason instead
  of a read past the buffer.
* **Integer overflow edges** — `VirtualAddress + VirtualSize` wrapping a 32-bit
  value, `PointerToRawData + SizeOfRawData` overflow, `e_lfanew` overflow,
  directory RVA + size ranges, and the image's own `range_in_image` /
  `range_in_file` helpers.
* **Resource ownership** — the bridge driver refuses a missing file, a directory
  and empty arguments, unload is idempotent, and a kernel bridge without a device
  cannot read anything.
* **End to end** — `--help`, unknown flags, a dropped `.txt` (with spaces in the
  path) and a missing path all fail cleanly with non-zero exit codes and never
  reach the kernel.

The PE fixtures are **built in memory** by `src/selftest/pe_fixtures.cpp`, so no
binary test files are committed and the malformed cases stay exact.

## Limitations

* **The bridge driver must be loadable.** Windows 11 24H2+ ships a vulnerable
  driver block list (ELAM); if `iqvw64e.sys` is blocked, `StartService` fails
  and Kartographer says so and exits. Disabling the block list (`HVCI` /
  Microsoft Vulnerable Driver Blocklist policy) is an environment choice, not
  something the tool does for you.
* **The mapped image has no unload path.** Unloading is an explicit non-goal of
  this project; after a successful map the pool allocation, the bridge service
  and the image all stay resident until reboot.
* **`DriverEntry` runs without a real driver lifecycle.** `DriverExtension` is
  `nullptr` and `DriverUnload` is `nullptr`; drivers that expect a real dispatch
  table or that create devices behave, but nothing will ever call `IRP_MJ_*`
  handlers registered on them unless the kernel routes IRPs there (it will not,
  because the object is not linked into the device tree).
* **Export forwarding is not resolved.** A forwarder such as
  `RtlDeleteElementGenericTableAvl` in some builds resolves to a stub inside the
  export directory; Kartographer detects that case and reports it instead of
  writing a bogus address.
* **At most four arguments** are forwarded through the `NtAddAtom` bridge, and
  concurrent mappers are detected (`ntoskrnl!NtAddAtom` is checked for an
  existing trampoline and the run aborts).
* The bridge driver is left running after a successful map on purpose (removing
  it would leave a mapped driver whose memory is still reachable); it *is*
  stopped and removed whenever a mapping fails.

## Where this deviates from the written spec

* **`IMAGE_FILE_DLL` is a warning, not a rejection.** The spec asks for
  `Characteristics` to contain `IMAGE_FILE_DLL`, but real driver images ship
  `Characteristics == 0x0022` (`IMAGE_FILE_EXECUTABLE_IMAGE |
  IMAGE_FILE_LARGE_ADDRESS_AWARE`) — both the vendored `iqvw64e.sys` and the
  kdmapper reference driver do. Enforcing the bit would reject every real
  driver, so Kartographer enforces `IMAGE_FILE_EXECUTABLE_IMAGE` strictly and
  warns when `IMAGE_FILE_DLL` is absent.
* **`ZwFlushInstructionCache` failure is fatal, but a missing export is a
  warning.** Every current build of ntoskrnl exports it; if a future build does
  not, the image is still correct on x86 because it was written before execution,
  so the tool continues with a `[!]`.
* **`MmSetPageProtection` failure is fatal only when the call itself fails.** If
  ntoskrnl does not export it, sections keep the executable pool default
  protection and a `[!]` is printed.
* **The build is Windows-SDK-only.** See "No WDK installation is required" above.

## Credits

* The kernel primitive comes from **Intel's signed `iqvw64e.sys`** (LAN access
  division), the same driver popularized for this technique by
  [TheCruZ/kdmapper](https://github.com/TheCruZ/kdmapper) — its
  `intel_driver.cpp` documents the IOCTL layout, the `MmMapIoSpace` write path
  and the `NtAddAtom` call bridge reproduced here. The vendored binary in
  `vendor/iqvw64e.sys` is that unmodified Intel-signed file
  (SHA-256 `4429f32db1cc70567919d7d47b844a91cf1329a6cd116f582305f3b7b60cd60B`).
* `POOL_FLAGS`/`ExAllocatePool2` semantics follow the Microsoft Learn WDK
  reference.

## Legal / ethical

This is a security-research tool. Use it only on systems you own and against
drivers you are authorized to test. Loading a signed driver that Microsoft
considers vulnerable, or mapping a driver that endpoint protection has not
approved, is exactly the kind of thing EDR is built to notice.