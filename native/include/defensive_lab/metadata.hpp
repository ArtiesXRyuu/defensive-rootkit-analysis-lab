#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace lab {
inline constexpr std::size_t max_json_bytes = 8192;

struct FileMetadata {
    std::string_view relative_path;
    std::uint64_t size_bytes;
};

std::string json_string(std::string_view text);
std::string metadata_json(const FileMetadata& metadata, std::string_view tool_version);
}
