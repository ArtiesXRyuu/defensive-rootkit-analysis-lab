#include "defensive_lab/error.hpp"

namespace lab {
Diagnostic diagnostic(Error error) noexcept {
    switch (error) {
    case Error::InvalidArguments: return {"INVALID_ARGUMENTS", "Check the command syntax and options.", 2};
    case Error::InvalidFixtureRoot: return {"INVALID_FIXTURE_ROOT", "Provide a dedicated local fixture directory.", 3};
    case Error::OutsideRoot: return {"PATH_OUTSIDE_ROOT", "Use a relative path within the fixture root.", 3};
    case Error::UnsupportedType: return {"UNSUPPORTED_FILE_TYPE", "The opened object is not a regular file.", 3};
    case Error::UnsafePath: return {"UNSAFE_PATH", "The path or file identity is unsafe.", 3};
    case Error::NotFound: return {"FILE_NOT_FOUND", "The fixture was not found.", 3};
    case Error::AccessDenied: return {"ACCESS_DENIED", "The fixture could not be opened with safe sharing or permissions.", 3};
    case Error::TooLarge: return {"FILE_TOO_LARGE", "The fixture exceeds the file size limit.", 3};
    case Error::InvalidOffset: return {"INVALID_OFFSET", "The read offset is outside the measured file.", 4};
    case Error::Overflow: return {"INTEGER_OVERFLOW", "The requested value cannot be represented.", 4};
    case Error::OutOfBounds: return {"OUT_OF_BOUNDS_READ", "The read length exceeds a supported bound.", 4};
    case Error::ShortRead: return {"SHORT_READ", "The file ended before the requested read completed.", 4};
    case Error::Io: return {"IO_ERROR", "The file operation failed.", 4};
    case Error::InvalidEncoding: return {"INVALID_ENCODING", "Expected a valid UTF-8 path.", 3};
    case Error::PeTruncatedDos: return {"PE_TRUNCATED_DOS", "The DOS header is incomplete.", 6};
    case Error::PeDosSignature: return {"PE_DOS_SIGNATURE", "The DOS signature is not MZ.", 6};
    case Error::PeOffset: return {"PE_INVALID_OFFSET", "The PE header offset is invalid.", 6};
    case Error::PeMissingSignature: return {"PE_MISSING_SIGNATURE", "The PE signature is incomplete.", 6};
    case Error::PeSignature: return {"PE_SIGNATURE", "The PE signature is invalid.", 6};
    case Error::PeTruncatedCoff: return {"PE_TRUNCATED_COFF", "The COFF header is incomplete.", 6};
    case Error::PeMachine: return {"PE_UNSUPPORTED_MACHINE", "The machine type is outside the supported subset.", 6};
    case Error::PeSectionCount: return {"PE_SECTION_COUNT", "The section count is outside the supported range.", 6};
    case Error::PeOptionalHeader: return {"PE_OPTIONAL_HEADER", "The declared optional header is too small.", 6};
    case Error::PeTruncatedOptional: return {"PE_TRUNCATED_OPTIONAL", "The declared optional header extends past EOF.", 6};
    case Error::PeFormat: return {"PE_UNSUPPORTED_FORMAT", "The optional header format is unsupported.", 6};
    case Error::PeInconsistent: return {"PE_INCONSISTENT_HEADERS", "The declared header fields are inconsistent.", 6};
    case Error::PeTruncatedSections: return {"PE_TRUNCATED_SECTIONS", "The section table extends past EOF.", 6};
    case Error::PeRawRange: return {"PE_RAW_RANGE", "Section raw data extends outside the file.", 6};
    case Error::PeResourceLimit: return {"PE_RESOURCE_LIMIT", "The PE metadata exceeds its resource limit.", 6};
    case Error::InputChanged: return {"INPUT_CHANGED", "The opened file changed during the read.", 4};
    case Error::Internal: break;
    }
    return {"INTERNAL_ERROR", "The analysis could not be completed.", 5};
}
}
