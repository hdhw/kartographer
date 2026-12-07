// Test binary entry point: runs the offline suite and reports failures.

#include "selftest/selftest.hpp"

#include "../diag/log.hpp"

#include <string>

namespace karto::selftest {
bool register_pe_tests();
bool register_platform_tests();
bool register_resource_tests();
bool register_executable_tests();
} // namespace karto::selftest

int main() {
    karto::diag::initialize();

    karto::selftest::register_pe_tests();
    karto::selftest::register_platform_tests();
    karto::selftest::register_resource_tests();
    karto::selftest::register_executable_tests();

    const unsigned int failures = karto::selftest::run_all();
    if (failures != 0) {
        karto::diag::error(L"%u self test(s) failed.", failures);
        return 1;
    }

    karto::diag::success(L"the complete offline test suite passed.");
    return 0;
}