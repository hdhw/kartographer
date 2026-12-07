#pragma once
// Pure text helpers shared by every module.
//
// Everything here is deliberately dependency free (no Win32, no STL streams)
// so the unit tests can exercise it in isolation.

#include <string>

namespace karto::text {

// Narrows a wide string to UTF-8, or to UTF-8/ASCII passthrough.
std::string to_utf8(const std::wstring& value);

// Widens a UTF-8/ASCII string.
std::wstring to_wide(const std::string& value);

// Trims leading/trailing whitespace (spaces, tabs, CR, LF) from both ends.
std::wstring trim(const std::wstring& value);

// Removes one layer of surrounding double quotes after trimming. Quoted paths
// with spaces ("C:\my drivers\foo.sys") are the normal drag-and-drop case.
std::wstring strip_quotes(const std::wstring& value);

// Adds surrounding double quotes when an argument contains whitespace, so it
// survives being re-serialised into a ShellExecuteEx command line.
std::wstring quote_argument(const std::wstring& value);

// Returns the lower-case extension including the dot (".sys"), or an empty
// string when the path has none.
std::wstring extension_of(const std::wstring& path);

// Parent directory of a path ("" when there is none).
std::wstring parent_of(const std::wstring& path);

// Joins two path fragments with exactly one separator.
std::wstring join(const std::wstring& left, const std::wstring& right);

// Case-insensitive ASCII lower-case copy.
std::string lower(const std::string& value);

bool equals_ignore_case(const std::string& left, const std::string& right);

} // namespace karto::text