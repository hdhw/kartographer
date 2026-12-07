#include "text.hpp"

#include <windows.h>

#include <algorithm>
#include <cctype>

namespace karto::text {

std::string to_utf8(const std::wstring& value) {
    if (value.empty()) {
        return std::string();
    }

    const int needed = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0,
                                           nullptr, nullptr);
    if (needed <= 0) {
        return std::string();
    }

    std::string narrow(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), &narrow[0], needed, nullptr,
                        nullptr);
    return narrow;
}

std::wstring to_wide(const std::string& value) {
    if (value.empty()) {
        return std::wstring();
    }

    const int needed = MultiByteToWideChar(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0);
    if (needed <= 0) {
        return std::wstring(value.begin(), value.end());
    }

    std::wstring wide(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), &wide[0], needed);
    return wide;
}

std::wstring trim(const std::wstring& value) {
    const wchar_t* whitespace = L" \t\r\n";
    const size_t first = value.find_first_not_of(whitespace);
    if (first == std::wstring::npos) {
        return std::wstring();
    }
    const size_t last = value.find_last_not_of(whitespace);
    return value.substr(first, last - first + 1);
}

std::wstring strip_quotes(const std::wstring& value) {
    std::wstring result = trim(value);
    if (result.size() >= 2 && result.front() == L'"' && result.back() == L'"') {
        result.erase(result.begin());
        result.pop_back();
        result = trim(result);
    }
    return result;
}

std::wstring quote_argument(const std::wstring& value) {
    const bool needs_quotes = value.find_first_of(L" \t") != std::wstring::npos;
    if (!needs_quotes) {
        return value;
    }
    return std::wstring(L"\"") + value + L"\"";
}

std::wstring extension_of(const std::wstring& path) {
    const size_t separator = path.find_last_of(L".\\/");
    if (separator == std::wstring::npos || path[separator] != L'.') {
        return std::wstring();
    }

    std::wstring extension(path, separator + 1);
    std::transform(extension.begin(), extension.end(), extension.begin(), [](wchar_t character) {
        return static_cast<wchar_t>((character >= L'A' && character <= L'Z') ? character + 32 : character);
    });
    return extension;
}

std::wstring parent_of(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return std::wstring();
    }
    if (slash == 0) {
        return L"\\";
    }
    return path.substr(0, slash);
}

std::wstring join(const std::wstring& left, const std::wstring& right) {
    if (left.empty()) {
        return right;
    }
    if (left.back() == L'\\' || left.back() == L'/') {
        return left + right;
    }
    return left + L"\\" + right;
}

std::string lower(const std::string& value) {
    std::string result(value);
    std::transform(result.begin(), result.end(), result.begin(), [](unsigned char character) {
        return static_cast<char>((character >= 'A' && character <= 'Z') ? character + 32 : character);
    });
    return result;
}

bool equals_ignore_case(const std::string& left, const std::string& right) {
    if (left.size() != right.size()) {
        return false;
    }
    for (size_t index = 0; index < left.size(); ++index) {
        const unsigned char first = static_cast<unsigned char>(left[index]);
        const unsigned char second = static_cast<unsigned char>(right[index]);
        if ((first >= 'A' && first <= 'Z' ? first + 32 : first) != (second >= 'A' && second <= 'Z' ? second + 32 : second)) {
            return false;
        }
    }
    return true;
}

} // namespace karto::text