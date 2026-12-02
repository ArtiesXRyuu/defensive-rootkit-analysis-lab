#include "defensive_lab/metadata.hpp"
#include "defensive_lab/error.hpp"
#include "defensive_lab/path_policy.hpp"
#include "defensive_lab/reader.hpp"

namespace lab {
std::string json_string(std::string_view text) {
    if (text.size() > max_path_bytes) throw Failure(Error::Internal);
    if (!valid_utf8(text)) throw Failure(Error::InvalidEncoding);
    constexpr std::string_view hex = "0123456789abcdef";
    std::string output = "\"";
    for (const unsigned char value : text) {
        switch (value) {
        case '"': output += "\\\""; break;
        case '\\': output += "\\\\"; break;
        default:
            if (value < 32) {
                output += "\\u00";
                output += hex[value >> 4U];
                output += hex[value & 15U];
            } else {
                output += static_cast<char>(value);
            }
        }
    }
    output += '"';
    return output;
}

std::string metadata_json(const FileMetadata& metadata, std::string_view tool_version) {
    relative_path(metadata.relative_path);
    if (metadata.size_bytes > max_file_size) throw Failure(Error::Internal);
    auto output = std::string(R"({"schema_version":"0.1.0","relative_path":)") +
        json_string(metadata.relative_path) + R"(,"size_bytes":)" +
        std::to_string(metadata.size_bytes) +
        R"(,"file_type":"regular","analysis_status":"completed","tool_version":)" +
        json_string(tool_version) +
        R"(,"errors":[],"limitations":["Content was not inspected."]})" + "\n";
    if (output.size() > max_json_bytes) throw Failure(Error::Internal);
    return output;
}
}
