#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace lab {
inline constexpr std::size_t max_path_bytes = 1024;
using Components = std::vector<std::string_view>;

bool valid_utf8(std::string_view text) noexcept;
Components relative_path(std::string_view path);
Components absolute_root(std::string_view path);

#ifdef _WIN32
std::wstring to_wide(std::string_view text);
std::string to_utf8(std::wstring_view text);
#endif
}
