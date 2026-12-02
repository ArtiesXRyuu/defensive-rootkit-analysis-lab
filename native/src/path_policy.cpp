#include "defensive_lab/path_policy.hpp"
#include "defensive_lab/error.hpp"

#include <algorithm>

#ifdef _WIN32
#include <windows.h>
#endif

namespace lab {
bool valid_utf8(std::string_view text) noexcept {
    for (std::size_t i = 0; i < text.size();) {
        const auto lead = static_cast<unsigned char>(text[i++]);
        if (lead < 0x80) continue;
        if (lead < 0xc2 || lead > 0xf4) return false;
        const std::size_t extra = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
        if (extra > text.size() - i) return false;
        const auto next = static_cast<unsigned char>(text[i]);
        if ((lead == 0xe0 && next < 0xa0) || (lead == 0xed && next > 0x9f) ||
            (lead == 0xf0 && next < 0x90) || (lead == 0xf4 && next > 0x8f)) return false;
        for (std::size_t j = 0; j < extra; ++j) {
            if ((static_cast<unsigned char>(text[i++]) & 0xc0) != 0x80) return false;
        }
    }
    return true;
}

namespace {
#ifdef _WIN32
bool reserved_device(std::string_view name) {
    std::string stem(name.substr(0, name.find('.')));
    while (!stem.empty() && stem.back() == ' ') stem.pop_back();
    for (auto& ch : stem) {
        if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 'a' + 'A');
    }
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
        stem == "CONIN$" || stem == "CONOUT$") return true;
    if (stem.compare(0, 3, "COM") != 0 && stem.compare(0, 3, "LPT") != 0) return false;
    const auto suffix = std::string_view(stem).substr(3);
    return (suffix.size() == 1 && suffix[0] >= '0' && suffix[0] <= '9') ||
           suffix == "\xc2\xb9" || suffix == "\xc2\xb2" || suffix == "\xc2\xb3";
}
#endif

Components split(std::string_view path, bool root) {
    const auto error = root ? Error::InvalidFixtureRoot : Error::UnsafePath;
    if (path.empty()) throw Failure(error);
#ifdef _WIN32
    const std::string_view separators = root ? "/\\" : "/";
#else
    const std::string_view separators = "/";
#endif
    Components parts;
    while (true) {
        const auto end = path.find_first_of(separators);
        const auto part = path.substr(0, end);
        if (part == "." || part == "..") throw Failure(root ? error : Error::OutsideRoot);
        if (part.empty() || part.size() > 255 ||
            part.find_first_of("\\:\"<>|?*") != std::string_view::npos ||
            std::any_of(part.begin(), part.end(), [](unsigned char ch) { return ch < 32 || ch == 127; })) {
            throw Failure(error);
        }
#ifdef _WIN32
        if (part.back() == '.' || part.back() == ' ' || reserved_device(part)) throw Failure(error);
#endif
        parts.push_back(part);
        if (end == std::string_view::npos) break;
        path.remove_prefix(end + 1);
    }
    return parts;
}
}

Components relative_path(std::string_view path) {
    if (path.empty() || path.size() > max_path_bytes) throw Failure(Error::UnsafePath);
    if (!valid_utf8(path)) throw Failure(Error::InvalidEncoding);
    if (path.front() == '/' || path.front() == '\\' ||
        (path.size() >= 2 && path[1] == ':')) throw Failure(Error::OutsideRoot);
    return split(path, false);
}

Components absolute_root(std::string_view path) {
    if (path.empty() || path.size() > max_path_bytes) throw Failure(Error::InvalidFixtureRoot);
    if (!valid_utf8(path)) throw Failure(Error::InvalidEncoding);
#ifdef _WIN32
    const auto drive = path.front();
    if (path.size() < 4 || !((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) ||
        path[1] != ':' || (path[2] != '\\' && path[2] != '/')) throw Failure(Error::InvalidFixtureRoot);
    return split(path.substr(3), true);
#else
    if (path.size() < 2 || path.front() != '/') throw Failure(Error::InvalidFixtureRoot);
    return split(path.substr(1), true);
#endif
}

#ifdef _WIN32
std::wstring to_wide(std::string_view text) {
    if (text.empty()) return {};
    if (text.size() > max_path_bytes) throw Failure(Error::InvalidArguments);
    const auto size = static_cast<int>(text.size());
    const auto required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), size, nullptr, 0);
    if (!required) throw Failure(Error::InvalidEncoding);
    std::wstring result(static_cast<std::size_t>(required), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), size, result.data(), required)) {
        throw Failure(Error::InvalidEncoding);
    }
    return result;
}

std::string to_utf8(std::wstring_view text) {
    if (text.empty()) return {};
    if (text.size() > max_path_bytes) throw Failure(Error::InvalidArguments);
    const auto size = static_cast<int>(text.size());
    const auto required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), size,
                                              nullptr, 0, nullptr, nullptr);
    if (!required) throw Failure(Error::InvalidEncoding);
    std::string result(static_cast<std::size_t>(required), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), size, result.data(), required,
                             nullptr, nullptr)) throw Failure(Error::InvalidEncoding);
    return result;
}
#endif
}
