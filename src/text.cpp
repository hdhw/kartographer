#include "text.hpp"

#include <windows.h>

namespace karto {

std::wstring to_wide(const std::string& value) {
    if (value.empty()) {
        return std::wstring();
    }

    const int needed = MultiByteToWideChar(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0);
    if (needed <= 0) {
        return std::wstring(value.begin(), value.end());
    }

    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), &wide[0], needed);
    return wide;
}

std::string to_utf8(const std::wstring& value) {
    if (value.empty()) {
        return std::string();
    }

    const int needed = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0,
                                           nullptr, nullptr);
    if (needed <= 0) {
        return std::string();
    }

    std::string narrow(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), &narrow[0], needed, nullptr,
                        nullptr);
    return narrow;
}

} // namespace karto