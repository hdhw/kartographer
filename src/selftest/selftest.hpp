#pragma once
// Test suite: a dependency-free miniature framework plus offline cases.
//
// Every case runs in user mode with an image that lives in memory. Nothing in
// this library loads a driver, opens a service or maps anything, so the whole
// suite is safe to run on a production machine and in CI.
//
// `run_all()` returns the number of failures, so both the `karto_tests`
// executable and `karto --self-test` can use it.

#include <cstdint>
#include <string>

#include "../text.hpp"

namespace karto::selftest {

// Registers a test case. Call from a static initializer: every registration in
// the linked translation units is picked up automatically.
bool register_case(const char* suite, const char* name, void (*function)());

// Registers every suite in the binary. Called by both karto --self-test and
// the karto_tests entry point, so the two always run the same cases.
bool register_pe_tests();
bool register_platform_tests();
bool register_resource_tests();
bool register_executable_tests();

// Runs every registered case, printing one line per case. Returns the failures.
unsigned int run_all();

// Throwing helpers: a case that returns normally is a pass; a failure must be
// raised with one of these so the message is kept with the case.
[[noreturn]] void fail_check(const std::string& file, unsigned int line, const std::string& expression,
                             const std::string& detail = std::string());
[[noreturn]] void fail_check_equal(const std::string& file, unsigned int line, const std::string& left,
                                   const std::string& right, const std::string& what);

// String-aware rendering for the assertion macros: C string literals would
// otherwise compare as pointers, so every comparison value is converted to
// text first.
inline std::wstring as_text(const wchar_t* value) {
    return value != nullptr ? std::wstring(value) : std::wstring();
}

inline std::wstring as_text(const char* value) {
    return value != nullptr ? karto::text::to_wide(value) : std::wstring();
}

inline std::wstring as_text(const std::wstring& value) {
    return value;
}

inline std::wstring as_text(const std::string& value) {
    return karto::text::to_wide(value);
}

template <typename T>
std::wstring as_text(const T& value) {
    return std::to_wstring(value);
}

} // namespace karto::selftest

// Assertion macros used by the cases.
#define KARTO_CHECK(expression)                                                                                       \
    do {                                                                                                              \
        if (!(expression)) {                                                                                          \
            ::karto::selftest::fail_check(__FILE__, __LINE__, #expression);                                           \
        }                                                                                                             \
    } while (false)

#define KARTO_CHECK_OP(left, right, comparison, description)                                                          \
    do {                                                                                                              \
        const std::wstring left_text = ::karto::selftest::as_text(left);                                              \
        const std::wstring right_text = ::karto::selftest::as_text(right);                                            \
        if (!(left_text comparison right_text)) {                                                                     \
            ::karto::selftest::fail_check_equal(__FILE__, __LINE__,                                                    \
                                                 ::karto::text::to_utf8(left_text),                                   \
                                                 ::karto::text::to_utf8(right_text), description);                    \
        }                                                                                                             \
    } while (false)

#define KARTO_CHECK_EQ(left, right) KARTO_CHECK_OP(left, right, ==, "values differ")
#define KARTO_CHECK_NE(left, right) KARTO_CHECK_OP(left, right, !=, "values are equal")
#define KARTO_CHECK_CONTAINS(haystack, needle)                                                                        \
    do {                                                                                                              \
        const std::string found_text = ::karto::text::to_utf8(::karto::selftest::as_text(haystack));                   \
        const std::string wanted = ::karto::text::to_utf8(::karto::selftest::as_text(needle));                        \
        if (found_text.find(wanted) == std::string::npos) {                                                           \
            ::karto::selftest::fail_check_equal(__FILE__, __LINE__, #haystack, #needle,                               \
                                                 "'" + wanted + "' is not part of '" + found_text + "'");              \
        }                                                                                                             \
    } while (false)