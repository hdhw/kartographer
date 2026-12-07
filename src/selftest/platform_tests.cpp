// Application level cases: argument parsing, path handling and the offline
// diagnostics report. Nothing here starts a service or maps anything.

#include "selftest/pe_fixtures.hpp"
#include "selftest/selftest.hpp"

#include "../app/config.hpp"
#include "../diag/diagnostics.hpp"
#include "../text.hpp"

#include <windows.h>

#include <string>

namespace karto::selftest {
namespace {

karto::app::Configuration parse_with_arguments(int argc, wchar_t** argv) {
    karto::app::Configuration configuration;
    std::wstring error;
    if (!karto::app::parse(argc, argv, configuration, error)) {
        fail_check(__FILE__, __LINE__, "configuration should parse", karto::text::to_utf8(error));
    }
    return configuration;
}

bool register_quoted_path_with_spaces() {
    return register_case("app", "quoted_path_with_spaces", [] {
        KARTO_CHECK_EQ(karto::text::strip_quotes(L"\"C:\\some path\\driver.sys\"").c_str(),
                      L"C:\\some path\\driver.sys");
        KARTO_CHECK_EQ(karto::text::strip_quotes(L"  \"C:\\some path\\driver.sys\"  ").c_str(),
                      L"C:\\some path\\driver.sys");
        KARTO_CHECK_EQ(karto::text::strip_quotes(L"C:\\plain\\driver.sys").c_str(), L"C:\\plain\\driver.sys");
        KARTO_CHECK_EQ(karto::text::strip_quotes(L"").c_str(), L"");
        KARTO_CHECK_EQ(karto::text::strip_quotes(L"\"\"").c_str(), L"");
    });
}

bool register_quote_argument() {
    return register_case("app", "argument_quoting_for_relaunch", [] {
        KARTO_CHECK_EQ(karto::text::quote_argument(L"C:\\plain\\driver.sys").c_str(), L"C:\\plain\\driver.sys");
        KARTO_CHECK_EQ(karto::text::quote_argument(L"C:\\some path\\driver.sys").c_str(),
                       L"\"C:\\some path\\driver.sys\"");
    });
}

bool register_extension_detection() {
    return register_case("app", "extension_and_parent_helpers", [] {
        KARTO_CHECK_EQ(karto::text::extension_of(L"C:\\drivers\\foo.sys").c_str(), L"sys");
        KARTO_CHECK_EQ(karto::text::extension_of(L"C:\\drivers\\foo.SYS").c_str(), L"sys");
        KARTO_CHECK_EQ(karto::text::extension_of(L"C:\\drivers\\foo").c_str(), L"");
        KARTO_CHECK_EQ(karto::text::extension_of(L"C:\\drivers\\noext\\").c_str(), L"");
        KARTO_CHECK_EQ(karto::text::parent_of(L"C:\\drivers\\foo.sys").c_str(), L"C:\\drivers");
        KARTO_CHECK_EQ(karto::text::join(L"C:\\drivers", L"vendor\\iqvw64e.sys").c_str(),
                       L"C:\\drivers\\vendor\\iqvw64e.sys");
        KARTO_CHECK_EQ(karto::text::join(L"C:\\drivers\\", L"vendor\\iqvw64e.sys").c_str(),
                       L"C:\\drivers\\vendor\\iqvw64e.sys");
    });
}

bool register_argument_parsing() {
    return register_case("app", "flags_and_positional_argument", [] {
        wchar_t* argv[] = {const_cast<wchar_t*>(L"karto.exe"), const_cast<wchar_t*>(L"C:\\drv\\foo.sys"), nullptr};
        const karto::app::Configuration configuration = parse_with_arguments(2, argv);
        KARTO_CHECK(configuration.mode == karto::app::RunMode::MapDriver);
        KARTO_CHECK_EQ(configuration.driver_path.c_str(), L"C:\\drv\\foo.sys");
    });
}

bool register_help_flag() {
    return register_case("app", "help_mode_and_unknown_flags", [] {
        wchar_t* help[] = {const_cast<wchar_t*>(L"karto.exe"), const_cast<wchar_t*>(L"--help"), nullptr};
        const karto::app::Configuration help_configuration = parse_with_arguments(2, help);
        KARTO_CHECK(help_configuration.mode == karto::app::RunMode::ShowHelp);

        wchar_t* selftest[] = {const_cast<wchar_t*>(L"karto.exe"), const_cast<wchar_t*>(L"--self-test"), nullptr};
        const karto::app::Configuration test_configuration = parse_with_arguments(2, selftest);
        KARTO_CHECK(test_configuration.mode == karto::app::RunMode::SelfTest);

        wchar_t* unknown[] = {const_cast<wchar_t*>(L"karto.exe"), const_cast<wchar_t*>(L"--nope"), nullptr};
        karto::app::Configuration broken;
        std::wstring error;
        KARTO_CHECK(karto::app::parse(2, unknown, broken, error) == false);
        KARTO_CHECK(error.find(L"--nope") != std::wstring::npos);

        wchar_t* verbose[] = {const_cast<wchar_t*>(L"karto.exe"), const_cast<wchar_t*>(L"-v"),
                          const_cast<wchar_t*>(L"C:\\drv\\foo.sys"), nullptr};
        const karto::app::Configuration verbose_configuration = parse_with_arguments(3, verbose);
        KARTO_CHECK(verbose_configuration.log_level == karto::diag::LogLevel::Debug);
        KARTO_CHECK_EQ(verbose_configuration.driver_path.c_str(), L"C:\\drv\\foo.sys");
    });
}

bool register_usage_text() {
    return register_case("app", "usage_text_mentions_every_switch", [] {
        const std::wstring usage = karto::app::usage_text();
        KARTO_CHECK(usage.find(L"--self-test") != std::wstring::npos);
        KARTO_CHECK(usage.find(L"--yes") != std::wstring::npos);
        KARTO_CHECK(usage.find(L"--verbose") != std::wstring::npos);
        KARTO_CHECK(usage.find(L"KARTO_DRIVER") != std::wstring::npos);
    });
}

bool register_log_levels() {
    return register_case("diag", "log_level_names_and_markers", [] {
        using karto::diag::LogLevel;
        KARTO_CHECK_EQ(karto::diag::level_name(LogLevel::Info), L"INFO");
        KARTO_CHECK_EQ(karto::diag::level_name(LogLevel::Success), L"SUCCESS");
        KARTO_CHECK_EQ(karto::diag::level_name(LogLevel::Warning), L"WARN");
        KARTO_CHECK_EQ(karto::diag::level_name(LogLevel::Error), L"ERROR");
        KARTO_CHECK_EQ(karto::diag::level_name(LogLevel::Debug), L"DEBUG");

        // The project's historical markers are preserved for each level.
        KARTO_CHECK_EQ(karto::diag::level_marker(LogLevel::Info), L"[*] ");
        KARTO_CHECK_EQ(karto::diag::level_marker(LogLevel::Success), L"[+] ");
        KARTO_CHECK_EQ(karto::diag::level_marker(LogLevel::Warning), L"[!] ");
        KARTO_CHECK_EQ(karto::diag::level_marker(LogLevel::Error), L"[-] ");

        LogLevel parsed = LogLevel::Error;
        KARTO_CHECK(karto::diag::parse_level(L"DEBUG", parsed) && parsed == LogLevel::Debug);
        KARTO_CHECK(karto::diag::parse_level(L"warn", parsed) && parsed == LogLevel::Warning);
        KARTO_CHECK(karto::diag::parse_level(L"nonsense", parsed) == false);
    });
}

bool register_operation_id() {
    return register_case("diag", "operation_identifier_is_stable_and_unique_per_process", [] {
        const std::wstring& first = karto::diag::operation_id();
        KARTO_CHECK(!first.empty());
        KARTO_CHECK(first.find(L"Karto-") == 0);
        KARTO_CHECK(first.find(std::to_wstring(static_cast<long long>(GetCurrentProcessId()))) != std::wstring::npos);
        KARTO_CHECK_EQ(first.c_str(), karto::diag::operation_id().c_str());
    });
}

bool register_error_descriptions() {
    return register_case("diag", "windows_error_descriptions", [] {
        const std::wstring access_denied = karto::diag::describe_last_error(5);
        KARTO_CHECK(access_denied.find(L"Access is denied") != std::wstring::npos ||
                    access_denied.find(L"access is denied") != std::wstring::npos);
        KARTO_CHECK(access_denied.find(L"(error 5)") != std::wstring::npos);

        const std::wstring bogus = karto::diag::describe_last_error(0xFFFFu);
        KARTO_CHECK(bogus.find(L"0xFFFF") != std::wstring::npos || bogus.find(L"65535") != std::wstring::npos);

        KARTO_CHECK(karto::diag::describe_ntstatus(0).find(L"STATUS_SUCCESS") != std::wstring::npos);
        KARTO_CHECK(karto::diag::describe_ntstatus(0xC0000005L).find(L"0xC0000005") != std::wstring::npos);
    });
}

bool register_environment_report() {
    return register_case("diag", "environment_report_needs_no_kernel_access", [] {
        const karto::diag::EnvironmentReport report = karto::diag::inspect_environment();
        KARTO_CHECK(report.os.query_succeeded);
        KARTO_CHECK(report.process_is_64bit);
        KARTO_CHECK(!report.executable_path.empty());
        // Reporting must not crash or leave anything behind, and must print.
        const unsigned int blocking = karto::diag::report_environment(report);
        KARTO_CHECK(blocking <= 3u);
        (void)blocking;
    });
}

bool register_pool_api_expectation() {
    return register_case("diag", "pool_allocator_api_version_gate", [] {
        karto::diag::OperatingSystem os = karto::diag::query_operating_system();
        KARTO_CHECK(os.major > 0);

        os.major = 10;
        os.minor = 0;
        os.build = 19041;
        KARTO_CHECK(karto::diag::supports_pool_allocator_api(os));

        os.build = 18363;
        KARTO_CHECK(karto::diag::supports_pool_allocator_api(os) == false);

        os.major = 6;
        os.build = 9600;
        KARTO_CHECK(karto::diag::supports_pool_allocator_api(os) == false);

        const karto::diag::OperatingSystem unknown = {};
        KARTO_CHECK(karto::diag::supports_pool_allocator_api(unknown)); // permissive when undetected
    });
}

constexpr bool (*kRegistrations[])() = {
    &register_quoted_path_with_spaces,
    &register_quote_argument,
    &register_extension_detection,
    &register_argument_parsing,
    &register_help_flag,
    &register_usage_text,
    &register_log_levels,
    &register_operation_id,
    &register_error_descriptions,
    &register_environment_report,
    &register_pool_api_expectation,
    nullptr,
};

} // namespace

bool register_platform_tests() {
    for (std::size_t index = 0; kRegistrations[index] != nullptr; ++index) {
        if (!kRegistrations[index]()) {
            return false;
        }
    }
    return true;
}

} // namespace karto::selftest