# Changelog

All notable changes to Kartographer. The project follows a plain
`MAJOR.MINOR.PATCH` version and a Keep-a-Changelog layout.

## [1.1.0] - 2026-12-07

Engineering and stability overhaul. No behavioural change to the mapping
sequence itself: every stage is the same, in the same order, and the public
interface (dropping a `.sys` onto `karto.exe`) is unchanged.

### Added

* `--self-test` runs the same 45 offline cases as the new `karto_tests.exe`
  target, printing the environment report and a pass/fail tally.
* `--yes` / `KARTO_YES=1` fail-safe confirmation gate: privileged work needs an
  explicit operator confirmation unless it is given. A non-interactive stdin
  (pipe, scheduler) can never prompt, so such runs are refused instead of
  proceeding silently.
* `-v` / `--verbose` and `KARTO_LOG_LEVEL`: level tokens (`[INFO]`, `[SUCCESS]`,
  `[WARN]`, `[ERROR]`, `[DEBUG]`), a per-run operation identifier
  (`op=Karto-<timestamp>-<pid>-<nonce>`), stage names and per-stage durations.
* `diag::describe_last_error()` / `describe_ntstatus()`: every Windows failure
  now prints the message and the numeric code.
* `diag::inspect_environment()` / `report_environment()`: OS version, x64 and
  elevation state, bridge-driver availability and the `ExAllocatePool2`
  availability gate (Windows 10 2004 / build 19041+).
* `src/selftest/`: a dependency-free test framework plus PE fixtures built in
  memory (no binary test files), covering valid images, malformed images,
  truncation, wrong architectures, malformed section tables, integer overflow
  edges, missing dependencies and resource-ownership guarantees.
* Release install rules (`cmake --install`), `CMakePresets.json` `debug` and
  `release-notests` presets, and CTest registration for both test targets.

### Fixed

* **Kernel crash on unelevated failure.** The bridge driver could be registered
  and started but then fail to open `\Device\Nal`, leaving a running kernel
  driver and a registry entry behind. The service is now stopped and deleted on
  every failure path after registration. (`vuln.cpp` → `platform/bridge_driver.cpp`)
* **Kernel crash on a leaked call stub.** If anything threw between patching
  `ntoskrnl!NtAddAtom` and restoring it, the machine would crash on the next
  atom operation. The stub is now restored by an RAII guard on every path.
* **PE parser offset bug.** `e_lfanew` was mutated by the overflow check it was
  supposed to protect, so every image with a non-zero header size was rejected
  with "NT signature (PE) is missing". This is the bug the new test suite was
  written to catch, and it is now covered by 45 cases.
* **Section table read past the end of the file.** The section table and the
  relocation/import directories were dereferenced without proving they lie
  inside the image; `image.cpp` now validates `SizeOfOptionalHeader`, the table
  extent, `SizeOfHeaders` and both directory ranges, with overflow-safe
  arithmetic throughout.
* **Signed/unsigned and conversion warnings** at `/W4`, including a `DWORD`-to-
  `uint16_t` narrowing and an unreachable-code warning in the Debug build.

### Changed

* The tree is now organized by module: `src/app`, `src/pe`, `src/diag`,
  `src/platform`, `src/kernel`, `src/selftest`, `src/compat`, `src/text.*`.
  Privileged code is confined to `src/platform` and `src/kernel`.
* Elevation now happens **after** PE validation, so a bad file never raises a
  UAC prompt. The elevated instance re-runs the same flow from the top.
* Logging is produced by a single implementation; the historical `[*] [+] [!] [-]`
  markers are preserved as the default output.
* Compiler hardening: `/sdl`, `/NXCOMPAT`, `/DYNAMICBASE`, `/GUARD:CF`.
* The dead `KARTO_USE_WDK` option was removed (it never included WDK headers);
  the WDK rationale is documented in the README instead.

### Security

* No new vulnerable-driver dependency: still exactly one bridge driver, vendored
  and documented.
* All external input (file path, PE bytes, command line, environment) is
  validated before use; every helper that touches a range proves the range
  first.
* Privileged paths require confirmation and fail safe (non-zero exit, unwind)
  when they cannot be completed.

## [1.0.0] - 2026-12-06

First working release.

* Drag-and-drop and prompted input, quoted paths with spaces.
* Auto-elevation through `ShellExecuteEx(runas)` with exit-code propagation.
* `[+] [-] [*] [!]` console prefixes with `SetConsoleTextAttribute` colors.
* Full pre-map PE validation.
* `iqvw64e.sys` bridge driver vendored under `vendor/`, loaded from disk through
  the Service Control Manager.
* Read/write primitive plus the `ntoskrnl!NtAddAtom` call bridge.
* The full map sequence: allocate pool (`ExAllocatePool2`), zero, copy sections,
  relocate, resolve imports, protect sections, flush the instruction cache, call
  `DriverEntry(DriverObject, RegistryPath)`.
* Per-stage failure rollback with non-zero exit codes.
* CMake + `CMakePresets.json`, warning-clean at `/W4`.