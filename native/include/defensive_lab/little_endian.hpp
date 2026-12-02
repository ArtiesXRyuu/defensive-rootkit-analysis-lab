#pragma once

#include "defensive_lab/error.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <type_traits>
#include <vector>

namespace lab {
template<class UInt>
UInt read_le(const std::vector<std::uint8_t>& bytes, std::size_t offset) {
    static_assert(std::is_unsigned_v<UInt> && sizeof(UInt) <= sizeof(std::uint64_t)
                  && !std::is_same_v<UInt, bool>);
    if (offset > bytes.size() || sizeof(UInt) > bytes.size() - offset) {
        throw Failure(Error::OutOfBounds);
    }
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < sizeof(UInt); ++i) {
        value |= static_cast<std::uint64_t>(bytes[offset + i]) << (8U * i);
    }
    return static_cast<UInt>(value);
}

inline std::uint64_t checked_multiply(std::uint64_t left, std::uint64_t right) {
    if (right && left > (std::numeric_limits<std::uint64_t>::max)() / right) {
        throw Failure(Error::Overflow);
    }
    return left * right;
}
}
