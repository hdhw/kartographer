#pragma once
// Small text helpers shared between the translation units.

#include <string>

namespace karto {

// Converts a narrow (UTF-8 or ASCII) string into a wide string.
std::wstring to_wide(const std::string& value);

// Converts a wide string into UTF-8.
std::string to_utf8(const std::wstring& value);

} // namespace karto