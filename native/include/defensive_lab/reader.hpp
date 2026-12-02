#pragma once

#include "defensive_lab/error.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string_view>
#include <type_traits>
#include <vector>

namespace lab {
inline constexpr std::uint64_t max_file_size = 16U * 1024U * 1024U;
inline constexpr std::size_t max_read_size = 64U * 1024U;

inline std::uint64_t checked_add(std::uint64_t left, std::uint64_t right) {
    if (right > (std::numeric_limits<std::uint64_t>::max)() - left) {
        throw Failure(Error::Overflow);
    }
    return left + right;
}

template<class Integer>
std::uint64_t checked_nonnegative(Integer value) {
    static_assert(std::is_integral_v<Integer> && sizeof(Integer) <= sizeof(std::uint64_t));
    if constexpr (std::is_signed_v<Integer>) {
        if (value < 0) {
            throw Failure(Error::Overflow);
        }
    }
    return static_cast<std::uint64_t>(value);
}

inline void validate_read(std::uint64_t size, std::uint64_t offset, std::size_t length) {
    if (offset > size) {
        throw Failure(Error::InvalidOffset);
    }
    if (length > max_read_size || checked_add(offset, length) > size) {
        throw Failure(Error::OutOfBounds);
    }
}

namespace detail {
// The backend returns zero at EOF and throws for I/O failure.
template<class ReadSome>
void read_exact(std::vector<std::uint8_t>& bytes, std::uint64_t offset, ReadSome read_some) {
    for (std::size_t done = 0; done < bytes.size();) {
        const auto remaining = bytes.size() - done;
        const auto count = read_some(checked_add(offset, done), bytes.data() + done, remaining);
        if (count == 0) {
            throw Failure(Error::ShortRead);
        }
        if (count > remaining) {
            throw Failure(Error::Io);
        }
        done += count;
    }
}
}

class Reader {
public:
    Reader(std::string_view root, std::string_view relative_file);
    ~Reader();
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;

    std::uint64_t size() const noexcept { return size_; }
    void verify_unchanged() const;
    std::vector<std::uint8_t> read(std::uint64_t offset, std::size_t length);

private:
    struct Platform;
    std::unique_ptr<Platform> platform_;
    std::uint64_t size_ = 0;
};
}
