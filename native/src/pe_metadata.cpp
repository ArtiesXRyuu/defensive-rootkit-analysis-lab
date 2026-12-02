#include "defensive_lab/pe_metadata.hpp"
#include "defensive_lab/little_endian.hpp"
#include "defensive_lab/metadata.hpp"
#include "defensive_lab/path_policy.hpp"
#include "defensive_lab/reader.hpp"

#include <algorithm>

namespace lab {
namespace {
constexpr std::uint16_t i386 = 0x014c;
constexpr std::uint16_t amd64 = 0x8664;
constexpr std::size_t dos_size = 64;
constexpr std::size_t signature_size = 4;
constexpr std::size_t coff_size = 20;
constexpr std::size_t section_size = 40;
constexpr std::size_t optional_fields_size = 70;
constexpr std::string_view hex = "0123456789abcdef";

void require_range(std::uint64_t size, std::uint64_t offset, std::uint64_t length, Error error) {
    if (offset > size || length > size - offset) throw Failure(error);
}

std::string hex_value(std::uint64_t value, unsigned width) {
    std::string result(width, '0');
    for (unsigned i = width; i > 0; --i) {
        result[i - 1U] = hex[value & 15U];
        value >>= 4U;
    }
    return result;
}

std::string section_label(const std::array<std::uint8_t, 8>& name) {
    std::string result;
    for (const auto byte : name) {
        if (!byte) break;
        if (byte >= 32 && byte <= 126 && byte != '\\') {
            result += static_cast<char>(byte);
        } else {
            result += "\\x" + hex_value(byte, 2);
        }
    }
    return result;
}

std::string section_bytes(const std::array<std::uint8_t, 8>& name) {
    std::string result;
    for (const auto byte : name) result += hex_value(byte, 2);
    return result;
}
}

PeMetadata parse_pe(Reader& reader) {
    const auto size = reader.size();
    require_range(size, 0, dos_size, Error::PeTruncatedDos);
    const auto dos = reader.read(0, dos_size);
    if (read_le<std::uint16_t>(dos, 0) != 0x5a4d) throw Failure(Error::PeDosSignature);

    const auto offset = read_le<std::uint32_t>(dos, 0x3c);
    if (offset < dos_size || (offset & 0x80000000U) != 0 || offset > size) {
        throw Failure(Error::PeOffset);
    }
    require_range(size, offset, signature_size, Error::PeMissingSignature);
    const auto signature = reader.read(offset, signature_size);
    if (read_le<std::uint32_t>(signature, 0) != 0x00004550) throw Failure(Error::PeSignature);

    const auto coff_offset = checked_add(offset, signature_size);
    require_range(size, coff_offset, coff_size, Error::PeTruncatedCoff);
    const auto coff = reader.read(coff_offset, coff_size);
    PeMetadata pe;
    pe.machine = read_le<std::uint16_t>(coff, 0);
    if (pe.machine != i386 && pe.machine != amd64) throw Failure(Error::PeMachine);
    const auto count = read_le<std::uint16_t>(coff, 2);
    if (count == 0 || count > max_pe_sections) throw Failure(Error::PeSectionCount);
    pe.timestamp_raw = read_le<std::uint32_t>(coff, 4);
    pe.optional_header_size = read_le<std::uint16_t>(coff, 16);
    pe.characteristics = read_le<std::uint16_t>(coff, 18);

    const auto optional_offset = checked_add(coff_offset, coff_size);
    if (pe.optional_header_size < 2) throw Failure(Error::PeOptionalHeader);
    require_range(size, optional_offset, pe.optional_header_size, Error::PeTruncatedOptional);
    const auto optional = reader.read(optional_offset,
                                      (std::min)(std::size_t{pe.optional_header_size}, optional_fields_size));
    const auto magic = read_le<std::uint16_t>(optional, 0);
    if (magic != 0x010b && magic != 0x020b) throw Failure(Error::PeFormat);
    pe.pe32_plus = magic == 0x020b;
    if (pe.pe32_plus != (pe.machine == amd64)) throw Failure(Error::PeInconsistent);
    if (pe.optional_header_size < (pe.pe32_plus ? 112 : 96)) {
        throw Failure(Error::PeOptionalHeader);
    }
    pe.entry_point_rva = read_le<std::uint32_t>(optional, 16);
    pe.image_base = pe.pe32_plus ? read_le<std::uint64_t>(optional, 24)
                                : read_le<std::uint32_t>(optional, 28);
    pe.section_alignment = read_le<std::uint32_t>(optional, 32);
    pe.file_alignment = read_le<std::uint32_t>(optional, 36);
    pe.size_of_image = read_le<std::uint32_t>(optional, 56);
    pe.size_of_headers = read_le<std::uint32_t>(optional, 60);
    pe.subsystem = read_le<std::uint16_t>(optional, 68);

    const auto table_offset = checked_add(optional_offset, pe.optional_header_size);
    const auto table_size = checked_multiply(count, section_size);
    require_range(size, table_offset, table_size, Error::PeTruncatedSections);
    if (pe.size_of_headers < checked_add(table_offset, table_size) || pe.size_of_headers > size) {
        throw Failure(Error::PeInconsistent);
    }

    static_assert(max_pe_sections * section_size <= max_read_size);
    const auto table = reader.read(table_offset, static_cast<std::size_t>(table_size));
    pe.sections.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        // The complete fixed-width row fits in the already validated table.
        const auto current = index * section_size;
        PeSection section;
        std::copy_n(table.data() + current, section.name.size(), section.name.begin());
        section.virtual_size = read_le<std::uint32_t>(table, current + 8);
        section.virtual_address = read_le<std::uint32_t>(table, current + 12);
        section.raw_size = read_le<std::uint32_t>(table, current + 16);
        section.raw_offset = read_le<std::uint32_t>(table, current + 20);
        section.characteristics = read_le<std::uint32_t>(table, current + 36);
        if (section.raw_size != 0) {
            require_range(size, section.raw_offset, section.raw_size, Error::PeRawRange);
        }
        pe.sections.push_back(section);
    }
    return pe;
}

std::string pe_metadata_json(const PeMetadata& pe, std::string_view path,
                             std::uint64_t size, std::string_view tool_version) {
    relative_path(path);
    if (pe.sections.empty() || pe.sections.size() > max_pe_sections ||
        size > max_file_size || tool_version.size() > 32) throw Failure(Error::PeResourceLimit);

    std::string output = R"({"schema_version":"0.1.0","relative_path":)";
    output += json_string(path) + R"(,"size_bytes":)" + std::to_string(size);
    output += R"(,"file_type":"regular","analysis_status":"completed","tool_version":)";
    output += json_string(tool_version);
    output += pe.pe32_plus ? R"(,"pe_format":"PE32+","architecture":"x86_64")"
                           : R"(,"pe_format":"PE32","architecture":"x86")";

    const auto number = [&output](std::string_view key, std::uint64_t value) {
        output += ",\"";
        output += key;
        output += "\":";
        output += std::to_string(value);
    };
    number("machine", pe.machine);
    number("number_of_sections", pe.sections.size());
    number("characteristics", pe.characteristics);
    number("timestamp_raw", pe.timestamp_raw);
    number("optional_header_size", pe.optional_header_size);
    number("entry_point_rva", pe.entry_point_rva);
    output += R"(,"image_base":)" + json_string("0x" + hex_value(pe.image_base, 16));
    number("section_alignment", pe.section_alignment);
    number("file_alignment", pe.file_alignment);
    number("size_of_image", pe.size_of_image);
    number("size_of_headers", pe.size_of_headers);
    number("subsystem", pe.subsystem);
    output += R"(,"sections":[)";
    bool first = true;
    for (const auto& section : pe.sections) {
        if (!first) output += ',';
        first = false;
        output += R"({"name":)" + json_string(section_label(section.name));
        output += R"(,"name_bytes_hex":)" + json_string(section_bytes(section.name));
        number("virtual_size", section.virtual_size);
        number("virtual_address", section.virtual_address);
        number("raw_size", section.raw_size);
        number("raw_offset", section.raw_offset);
        number("characteristics", section.characteristics);
        output += '}';
    }
    output += R"(],"errors":[],"limitations":["Header metadata only.","COFF timestamp is unverified.","Loadability and safety were not evaluated."]})";
    output += '\n';
    if (output.size() > max_pe_json_bytes) throw Failure(Error::PeResourceLimit);
    return output;
}
}
