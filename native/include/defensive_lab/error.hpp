#pragma once

#include <exception>
#include <string_view>

namespace lab {
enum class Error {
    InvalidArguments, InvalidFixtureRoot, OutsideRoot, UnsupportedType,
    UnsafePath, NotFound, AccessDenied, TooLarge, InvalidOffset,
    Overflow, OutOfBounds, ShortRead, Io, InvalidEncoding, Internal,
    PeTruncatedDos, PeDosSignature, PeOffset, PeMissingSignature, PeSignature,
    PeTruncatedCoff, PeMachine, PeSectionCount, PeOptionalHeader, PeTruncatedOptional,
    PeFormat, PeInconsistent, PeTruncatedSections, PeRawRange, PeResourceLimit, InputChanged
};

struct Failure final : std::exception {
    explicit Failure(Error value) noexcept : code(value) {}
    const char* what() const noexcept override { return "Static analysis failed"; }
    Error code;
};

struct Diagnostic {
    std::string_view code;
    std::string_view message;
    int exit_code;
};
Diagnostic diagnostic(Error error) noexcept;
}
