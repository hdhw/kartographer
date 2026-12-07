#include "selftest/selftest.hpp"

#include "../diag/log.hpp"

#include <cstdio>
#include <exception>
#include <stdexcept>
#include <string>
#include <vector>

namespace karto::selftest {
namespace {

struct TestCase {
    const char* suite;
    const char* name;
    void (*function)();
};

std::vector<TestCase>& registry() {
    // Function local static: constructed before the first registration call and
    // never destroyed, so cases can register from other static initializers.
    static std::vector<TestCase>* cases = new std::vector<TestCase>();
    return *cases;
}

} // namespace

bool register_case(const char* suite, const char* name, void (*function)()) {
    registry().push_back(TestCase{suite, name, function});
    return true;
}

unsigned int run_all() {
    unsigned int failures = 0;
    unsigned int total = 0;

    for (const TestCase& test : registry()) {
        ++total;
        std::string message;
        bool passed = true;
        try {
            test.function();
        } catch (const std::exception& error) {
            passed = false;
            message = error.what();
        } catch (...) {
            passed = false;
            message = "unknown exception escaped the test case";
        }

        if (passed) {
            diag::success(L"self test passed: %hs.%hs", test.suite, test.name);
        } else {
            ++failures;
            diag::error(L"self test FAILED: %hs.%hs - %hs", test.suite, test.name, message.c_str());
        }
    }

    diag::info(L"offline self tests: %u total, %u failed.", total, failures);
    return failures;
}

namespace detail {

// Thrown by the assertion macros through the helpers above.
struct CheckFailure : std::exception {
    explicit CheckFailure(std::string what)
        : what_(std::move(what)) {
    }

    const char* what() const noexcept override {
        return what_.c_str();
    }

private:
    std::string what_;
};

[[noreturn]] void raise(CheckFailure&& failure) {
    throw CheckFailure(failure.what());
}

} // namespace detail

void fail_check(const std::string& file, unsigned int line, const std::string& expression, const std::string& detail) {
    detail::raise(detail::CheckFailure("check failed in " + file + ":" + std::to_string(line) + ": " + expression +
                                       (detail.empty() ? std::string() : std::string(" (") + detail + ")")));
}

void fail_check_equal(const std::string& file, unsigned int line, const std::string& left, const std::string& right,
                      const std::string& what) {
    detail::raise(detail::CheckFailure("comparison failed in " + file + ":" + std::to_string(line) + ": " + left +
                                       " vs " + right + " (" + what + ")"));
}

} // namespace karto::selftest