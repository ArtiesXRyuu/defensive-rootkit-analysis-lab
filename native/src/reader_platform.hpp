#pragma once

#include "defensive_lab/reader.hpp"

namespace lab {
struct Reader::Platform {
    Platform(std::string_view root, std::string_view path);
    ~Platform();
    std::uint64_t measured_size() const noexcept;
    void verify_unchanged() const;
    std::size_t read_some(std::uint64_t offset, std::uint8_t* output, std::size_t length);

private:
    struct State;
    std::unique_ptr<State> state;
};
}
