#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace lab {
class Reader;
inline constexpr std::size_t max_pe_sections = 96;
inline constexpr std::size_t max_pe_json_bytes = 32768;

struct PeSection {
    std::array<std::uint8_t, 8> name{};
    std::uint32_t virtual_size{};
    std::uint32_t virtual_address{};
    std::uint32_t raw_size{};
    std::uint32_t raw_offset{};
    std::uint32_t characteristics{};
};

struct PeMetadata {
    bool pe32_plus{};
    std::uint16_t machine{};
    std::uint16_t characteristics{};
    std::uint16_t optional_header_size{};
    std::uint16_t subsystem{};
    std::uint32_t timestamp_raw{};
    std::uint32_t entry_point_rva{};
    std::uint64_t image_base{};
    std::uint32_t section_alignment{};
    std::uint32_t file_alignment{};
    std::uint32_t size_of_image{};
    std::uint32_t size_of_headers{};
    std::vector<PeSection> sections;
};

PeMetadata parse_pe(Reader& reader);
std::string pe_metadata_json(const PeMetadata& pe, std::string_view path,
                             std::uint64_t size, std::string_view tool_version);
}
