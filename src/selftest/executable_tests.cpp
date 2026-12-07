// End to end behaviour of the shipped executable, exercised offline:
// argument handling, validation failures and help output. Every case runs
// karto.exe and only ever feeds it files that cannot be mapped, so the tests are
// safe to run anywhere.

#include "selftest/selftest.hpp"

#include <windows.h>

#include <cstring>
#include <string>
#include <vector>

namespace karto::selftest {
namespace {

struct ProcessOutput {
    unsigned long exit_code = 0xFFFFFFFF;
    std::string standard_output;
};

// Path of the mapper executable that sits next to this test binary.
// It must never be this test binary: launching karto_tests from karto_tests
// would recurse forever, which is exactly the kind of accident this guard
// exists to prevent.
std::wstring karto_executable_path() {
    std::wstring path(32768, L'\0');
    const unsigned long length = GetModuleFileNameW(nullptr, &path[0], static_cast<unsigned long>(path.size()));
    path.resize(length == 0 ? 0 : length);

    const size_t separator = path.find_last_of(L"\\/");
    const std::wstring module_name = separator == std::wstring::npos ? path : path.substr(separator + 1);
    if (module_name == L"karto.exe") {
        return path;
    }

    const std::wstring directory = separator == std::wstring::npos ? std::wstring() : path.substr(0, separator + 1);
    const std::wstring candidate = directory + L"karto.exe";
    if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return candidate;
    }

    fail_check(__FILE__, __LINE__, "karto.exe must sit next to karto_tests.exe",
               "the test binary refuses to run the mapper any other way");
}

ProcessOutput run_karto(const std::wstring& arguments) {
    ProcessOutput result;
    const std::wstring command_line = L"\"" + karto_executable_path() + L"\" " + arguments;

    SECURITY_ATTRIBUTES security = {};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;

    HANDLE read_pipe = nullptr;
    HANDLE write_pipe = nullptr;
    if (CreatePipe(&read_pipe, &write_pipe, &security, 0) == 0) {
        fail_check(__FILE__, __LINE__, "CreatePipe for stdout capture", "pipe creation failed");
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = write_pipe;
    startup.hStdError = write_pipe;

    PROCESS_INFORMATION process = {};
    std::vector<wchar_t> writable(command_line.begin(), command_line.end());
    writable.push_back(L'\0');

    const BOOL started = CreateProcessW(nullptr, writable.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                        nullptr, nullptr, &startup, &process);
    CloseHandle(write_pipe);

    if (started == 0) {
        CloseHandle(read_pipe);
        fail_check(__FILE__, __LINE__, "CreateProcessW(karto.exe)", "could not start the executable");
    }

    std::string output;
    char buffer[4096] = {};
    unsigned long read = 0;
    while (ReadFile(read_pipe, buffer, sizeof(buffer) - 1, &read, nullptr) != 0 && read != 0) {
        output.append(buffer, read);
    }
    CloseHandle(read_pipe);

    WaitForSingleObject(process.hProcess, 60000);
    GetExitCodeProcess(process.hProcess, &result.exit_code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    result.standard_output = output;
    return result;
}

// The logger writes UTF-8 when stdout is redirected, so the captured output is
// narrow text with CRLF line endings; normalise it before substring checks.
std::string normalise(const std::string& value) {
    std::string result;
    for (char character : value) {
        if (character == '\0' || character == '\r') {
            continue;
        }
        result.push_back(character);
    }
    return result;
}

std::wstring temporary_text_image(const std::wstring& file_name) {
    wchar_t directory[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, directory);
    const std::wstring path = std::wstring(directory) + L"karto tests\\" + file_name;
    CreateDirectoryW((std::wstring(directory) + L"karto tests").c_str(), nullptr);

    const HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        fail_check(__FILE__, __LINE__, "temporary file creation", "could not create the text fixture");
    }
    // Long enough to matter: a file shorter than sizeof(IMAGE_DOS_HEADER) is
    // rejected for a different reason, and this case targets the DOS magic.
    char contents[300] = {};
    std::memset(contents, 'x', sizeof(contents) - 2);
    contents[sizeof(contents) - 2] = '\r';
    contents[sizeof(contents) - 1] = '\n';
    unsigned long written = 0;
    WriteFile(file, contents, sizeof(contents), &written, nullptr);
    CloseHandle(file);
    return path;
}

bool register_help_output() {
    return register_case("executable", "help_prints_usage", [] {
        const ProcessOutput output = run_karto(L"--help");
        KARTO_CHECK_EQ(std::to_string(output.exit_code), std::to_string(0));
        KARTO_CHECK_CONTAINS(normalise(output.standard_output), "karto.exe --self-test");
        KARTO_CHECK_CONTAINS(normalise(output.standard_output), "KARTO_DRIVER");
    });
}

bool register_invalid_arguments_rejected() {
    return register_case("executable", "unknown_option_is_rejected", [] {
        const ProcessOutput output = run_karto(L"--definitely-not-an-option");
        KARTO_CHECK_EQ(std::to_string(output.exit_code), std::to_string(1));
        KARTO_CHECK_CONTAINS(normalise(output.standard_output), "invalid arguments");
    });
}

bool register_non_pe_file_never_enters_the_kernel() {
    return register_case("executable", "text_file_is_refused_before_any_kernel_work", [] {
        const std::wstring path = temporary_text_image(L"not a driver.txt");
        const ProcessOutput output = run_karto(L"\"" + path + L"\"");
        DeleteFileW(path.c_str());

        KARTO_CHECK_EQ(std::to_string(output.exit_code), std::to_string(1));
        KARTO_CHECK_CONTAINS(normalise(output.standard_output), "[-]");
        KARTO_CHECK_CONTAINS(normalise(output.standard_output), "DOS signature");
    });
}

bool register_missing_path_reported() {
    return register_case("executable", "missing_path_is_reported_with_error_code", [] {
        const ProcessOutput output = run_karto(L"Z:\\nowhere\\nothing.sys");
        KARTO_CHECK_EQ(std::to_string(output.exit_code), std::to_string(1));
        KARTO_CHECK_CONTAINS(normalise(output.standard_output), "[-]");
    });
}

bool register_text_file_with_a_space_in_the_path() {
    return register_case("executable", "quoted_path_with_spaces_is_handled", [] {
        const std::wstring path = temporary_text_image(L"another not a driver.txt");
        const ProcessOutput output = run_karto(L"\"" + path + L"\"");
        DeleteFileW(path.c_str());

        KARTO_CHECK_EQ(std::to_string(output.exit_code), std::to_string(1));
        KARTO_CHECK_CONTAINS(normalise(output.standard_output), "[-]");
        KARTO_CHECK_CONTAINS(normalise(output.standard_output), "another not a driver.txt");
    });
}

constexpr bool (*kRegistrations[])() = {
    &register_help_output,
    &register_invalid_arguments_rejected,
    &register_non_pe_file_never_enters_the_kernel,
    &register_missing_path_reported,
    &register_text_file_with_a_space_in_the_path,
    nullptr,
};

} // namespace

bool register_executable_tests() {
    for (std::size_t index = 0; kRegistrations[index] != nullptr; ++index) {
        if (!kRegistrations[index]()) {
            return false;
        }
    }
    return true;
}

} // namespace karto::selftest