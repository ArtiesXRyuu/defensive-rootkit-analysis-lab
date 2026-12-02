#include "reader_platform.hpp"

namespace lab {
Reader::Reader(std::string_view root, std::string_view relative_file)
    : platform_(std::make_unique<Platform>(root, relative_file)),
      size_(platform_->measured_size()) {
    if (size_ > max_file_size) throw Failure(Error::TooLarge);
}

Reader::~Reader() = default;

void Reader::verify_unchanged() const { platform_->verify_unchanged(); }

std::vector<std::uint8_t> Reader::read(std::uint64_t offset, std::size_t length) {
    validate_read(size_, offset, length);
    std::vector<std::uint8_t> bytes(length);
    detail::read_exact(bytes, offset, [this](auto position, auto output, auto count) {
        return platform_->read_some(position, output, count);
    });
    return bytes;
}
}
