#include "defensive_lab/little_endian.hpp"
#include "defensive_lab/pe_metadata.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
template<class Call>
void fails(lab::Error expected, Call call) {
    try {
        call();
    } catch (const lab::Failure& failure) {
        require(failure.code == expected, "Unexpected diagnostic");
        return;
    }
    throw std::runtime_error("Expected a diagnostic");
}
void endian_and_arithmetic() {
    const std::vector<std::uint8_t> bytes{0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0xf1};
    require(lab::read_le<std::uint16_t>(bytes, 1) == 0xabcd, "u16 offset");
    require(lab::read_le<std::uint32_t>(bytes, 4) == 0xf1234567, "u32 exact boundary");
    require(lab::read_le<std::uint64_t>(bytes, 0) == 0xf123456789abcdefULL, "u64 precision");
    fails(lab::Error::OutOfBounds, [&] { lab::read_le<std::uint64_t>(bytes, 1); });
    fails(lab::Error::OutOfBounds, [&] { lab::read_le<std::uint16_t>(bytes, bytes.size()); });
    fails(lab::Error::OutOfBounds, [&] { lab::read_le<std::uint16_t>(bytes, (std::numeric_limits<std::size_t>::max)()); });
    constexpr auto top = (std::numeric_limits<std::uint64_t>::max)();
    require(lab::checked_multiply(96, 40) == 3840, "Section table size");
    require(lab::checked_multiply(top, 1) == top && lab::checked_multiply(0, top) == 0, "Arithmetic boundaries");
    fails(lab::Error::Overflow, [=] { lab::checked_multiply(top, 2); });
}
void json_limits() {
    lab::PeMetadata pe;
    pe.pe32_plus = true;
    pe.machine = 0x8664;
    pe.image_base = (std::numeric_limits<std::uint64_t>::max)();
    pe.sections.resize(lab::max_pe_sections);
    for (auto& section : pe.sections) {
        section.name.fill(0xff);
        section.characteristics = 0xffffffffU;
        section.raw_size = section.raw_offset = section.virtual_size = section.virtual_address = 0xffffffffU;
    }
    const auto data = lab::pe_metadata_json(pe, "safe/data.bin", 16777216, "0.1.0");
    require(data.find("\"image_base\":\"0xffffffffffffffff\"") != std::string::npos, "Lossless image base");
    require(data.find("\"name_bytes_hex\":\"ffffffffffffffff\"") != std::string::npos, "Raw section name");
    require(data.size() <= lab::max_pe_json_bytes, "Largest section count fits output limit");
    pe.sections.emplace_back();
    fails(lab::Error::PeResourceLimit, [&] { lab::pe_metadata_json(pe, "safe.bin", 0, "0.1.0"); });
    pe.sections.clear();
    fails(lab::Error::PeResourceLimit, [&] { lab::pe_metadata_json(pe, "safe.bin", 0, "0.1.0"); });
}
}
#ifdef _WIN32
int wmain(int argc, wchar_t* argv[]) {
#else
int main(int argc, char* argv[]) {
#endif
    try {
        if (argc != 2) return 2;
#ifdef _WIN32
        const std::wstring_view option = argv[1];
        const std::string_view group = option == L"endian" ? "endian" : option == L"json" ? "json" : "";
#else
        const std::string_view group = argv[1];
#endif
        if (group == "endian") endian_and_arithmetic();
        else if (group == "json") json_limits();
        else return 2;
        std::cout << group << " PASS\n";
        return 0;
    } catch (const std::exception& failure) {
        std::cerr << failure.what() << '\n';
        return 1;
    }
}
