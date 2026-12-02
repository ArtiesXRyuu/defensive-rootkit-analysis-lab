#include "defensive_lab/metadata.hpp"
#include "defensive_lab/path_policy.hpp"
#include "defensive_lab/reader.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

namespace {
using lab::Error;
using lab::Failure;

void expect(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template<class Run>
void reject(Error error, Run run) {
    try {
        run();
    } catch (const Failure& failure) {
        expect(failure.code == error, "Unexpected failure classification");
        return;
    }
    throw std::runtime_error("Expected failure");
}

void arithmetic() {
    constexpr auto top = (std::numeric_limits<std::uint64_t>::max)();
    expect(lab::checked_add(19, 23) == 42, "Normal addition");
    expect(lab::checked_add(0, 0) == 0 && lab::checked_add(top, 0) == top, "Zero boundary");
    expect(lab::checked_add(top - 1, 1) == top, "Maximum");
    reject(Error::Overflow, [=] { lab::checked_add(top, 1); });
    reject(Error::Overflow, [] { lab::checked_nonnegative(-1); });
    expect(lab::checked_nonnegative(0) == 0, "Zero conversion");
    expect(lab::checked_nonnegative(top) == top, "Unsigned maximum conversion");
    lab::validate_read(16, 16, 0);
    lab::validate_read(16, 15, 1);
    reject(Error::InvalidOffset, [] { lab::validate_read(16, 17, 0); });
    reject(Error::OutOfBounds, [] { lab::validate_read(16, 15, 2); });
    reject(Error::OutOfBounds, [] { lab::validate_read(lab::max_file_size, 0, lab::max_read_size + 1); });
    reject(Error::Overflow, [=] { lab::validate_read(top, top, 1); });
}

void serialization() {
    const std::string input = "\"\\\n\t\r\x01";
    expect(lab::json_string(input) == R"("\"\\\u000a\u0009\u000d\u0001")", "JSON escaping");
    expect(lab::json_string(std::string_view("\0", 1)) == R"("\u0000")", "NUL escaping");
    expect(lab::json_string("\xf0\x9f\x99\x82") == "\"\xf0\x9f\x99\x82\"", "Valid four-byte UTF-8");
    expect(lab::valid_utf8("\xef\xbf\xbf"), "Valid three-byte scalar");
    reject(Error::InvalidEncoding, [] { lab::json_string("\xc0\xaf"); });
    reject(Error::InvalidEncoding, [] { lab::relative_path("\xed\xa0\x80"); });
    reject(Error::InvalidEncoding, [] { lab::relative_path("\xf4\x90\x80\x80"); });
    reject(Error::InvalidEncoding, [] { lab::relative_path("\xe2\x82"); });
    reject(Error::UnsafePath, [] { lab::relative_path("a//b"); });
    reject(Error::UnsafePath, [] { lab::relative_path(std::string(lab::max_path_bytes + 1, 'a')); });
}

void reader(const std::string& root) {
    lab::Reader empty(root, "empty.bin");
    expect(empty.size() == 0 && empty.read(0, 0).empty(), "Empty file and EOF");
    reject(Error::OutOfBounds, [&] { empty.read(0, 1); });
    lab::Reader single(root, "single.bin");
    expect(single.size() == 1 && single.read(0, 1) == std::vector<std::uint8_t>{42}, "Single byte");
    lab::Reader binary(root, "sub/short.bin");
    expect(binary.size() == 4, "Measured size");
    expect(binary.read(1, 2) == std::vector<std::uint8_t>({0x41, 0x7f}), "Partial read");
    expect(binary.read(3, 1).front() == 255, "Last byte");
    expect(binary.read(4, 0).empty(), "Zero at EOF");
    reject(Error::InvalidOffset, [&] { binary.read(5, 0); });
    reject(Error::OutOfBounds, [&] { binary.read(4, 1); });
    lab::Reader text(root, "normal.txt");
    expect(text.size() > 8 && text.read(0, 1).front() == 'l', "Normal file");
    lab::Reader exact(root, "limit.bin");
    expect(exact.size() == lab::max_file_size, "Exact size limit");
    expect(exact.read(exact.size() - lab::max_read_size, lab::max_read_size).back() == 0, "Exact read limit");
    reject(Error::TooLarge, [&] { lab::Reader oversized(root, "oversized.bin"); });

    // Exercise the exact shared loop with synthetic partial transfers and EOF.
    std::vector<std::uint8_t> bytes(4);
    lab::detail::read_exact(bytes, 9, [](auto offset, auto* output, auto) {
        *output = static_cast<std::uint8_t>(offset);
        return std::size_t{1};
    });
    expect(bytes == std::vector<std::uint8_t>({9, 10, 11, 12}), "Repeated partial transfers");
    reject(Error::ShortRead, [&] {
        lab::detail::read_exact(bytes, 0, [](auto offset, auto*, auto) {
            return offset == 0 ? std::size_t{1} : std::size_t{0};
        });
    });
    reject(Error::Io, [&] {
        lab::detail::read_exact(bytes, 0, [](auto, auto*, auto) -> std::size_t { throw Failure(Error::Io); });
    });
}
}

#ifdef _WIN32
int wmain(int argc, wchar_t* argv[]) {
    const auto arg = [argv](int i) { return lab::to_utf8(argv[i]); };
#else
int main(int argc, char* argv[]) {
    const auto arg = [argv](int i) { return std::string(argv[i]); };
#endif
    try {
        if (argc == 2 && arg(1) == "arithmetic") arithmetic();
        else if (argc == 2 && arg(1) == "serialization") serialization();
        else if (argc == 3 && arg(1) == "reader") reader(arg(2));
        else return 2;
        std::cout << arg(1) << ": PASS\n";
        return 0;
    } catch (const Failure& failure) {
        std::cerr << lab::diagnostic(failure.code).code << '\n';
    } catch (const std::exception& failure) {
        std::cerr << failure.what() << '\n';
    }
    return 1;
}
