#pragma once
// Application module: command line, orchestration, exit codes.
//
// The application owns the top level flow only:
//   configuration -> input resolution -> PE validation -> privilege ->
//   confirmation gate -> mapping -> console pause.
// Privileged work is delegated to kernel::map_driver and nothing here talks to
// a driver or to kernel memory.

#include <string>

namespace karto::app {

// Exit codes, part of the project's interface.
constexpr int kExitSuccess = 0;         // image mapped, DriverEntry succeeded
constexpr int kExitFailure = 1;         // validation, mapping or input error
constexpr int kExitNoPrivileges = 2;    // elevation refused or impossible
constexpr int kExitSelfTestFailures = 3; // --self-test found blocking problems

int run(int argc, wchar_t* argv[]);

} // namespace karto::app