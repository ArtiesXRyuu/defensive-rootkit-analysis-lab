#include "defensive_lab/error.hpp"
#include "defensive_lab/metadata.hpp"
#include "defensive_lab/path_policy.hpp"
#include "defensive_lab/pe_metadata.hpp"
#include "defensive_lab/reader.hpp"

#include <algorithm>
#include <iostream>
#ifdef _WIN32
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#endif
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace {
constexpr std::string_view usage =
    "Usage: defensive-lab-native [--help | --version]\n"
    "       defensive-lab-native metadata --fixture-root <absolute-root> --file <relative-file>\n"
    "       defensive-lab-native pe-metadata --fixture-root <absolute-root> --file <relative-file>\n";

void require_integrity_namespace(std::string_view root) {
    constexpr std::string_view prefix = "defensive-lab-part04-";
    for (const auto part : lab::absolute_root(root)) {
        if (part.size() <= prefix.size() || part.size() > prefix.size() + 64 ||
            part.substr(0, prefix.size()) != prefix) continue;
        const auto suffix = part.substr(prefix.size());
        const auto allowed = [](const char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '-';
        };
        if (std::all_of(suffix.begin(), suffix.end(), allowed)) return;
    }
    throw lab::Failure(lab::Error::InvalidFixtureRoot);
}

int stream_fixture(lab::Reader& reader) {
    reader.verify_unchanged();
#ifdef _WIN32
    if (_setmode(_fileno(stdout), _O_BINARY) == -1) throw lab::Failure(lab::Error::Io);
#endif
    std::cout << "DFL1 " << reader.size() << '\n' << std::flush;
    if (!std::cout) throw lab::Failure(lab::Error::Io);
    for (std::uint64_t offset = 0; offset < reader.size();) {
        const auto length = static_cast<std::size_t>(
            (std::min)(reader.size() - offset, std::uint64_t{lab::max_read_size}));
        const auto bytes = reader.read(offset, length);
        std::cout.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!std::cout) throw lab::Failure(lab::Error::Io);
        offset = lab::checked_add(offset, length);
    }
    reader.verify_unchanged();
    std::cout << std::flush;
    if (!std::cout) throw lab::Failure(lab::Error::Io);
    return 0;
}

template<class GetArg>
int run(int argc, GetArg arg) {
    if (argc == 2) {
        const auto option = arg(1);
        if (option == "--help") {
            std::cout << usage << "Offline defensive laboratory CLI.\n";
            return 0;
        }
        if (option == "--version") {
            std::cout << LAB_VERSION << '\n';
            return 0;
        }
    }
    if (argc != 6) throw lab::Failure(lab::Error::InvalidArguments);
    const auto command = arg(1);
    if (command != "metadata" && command != "pe-metadata" && command != "integrity-read") {
        throw lab::Failure(lab::Error::InvalidArguments);
    }
    std::optional<std::string> root;
    std::optional<std::string> filename;
    for (int i = 2; i < argc; i += 2) {
        const auto label = arg(i);
        auto value = arg(i + 1);
        if (value.empty() || value == "--file" || value == "--fixture-root") {
            throw lab::Failure(lab::Error::InvalidArguments);
        }
        if (label == "--fixture-root" && !root) {
            root = std::move(value);
        } else if (label == "--file" && !filename) {
            filename = std::move(value);
        } else {
            throw lab::Failure(lab::Error::InvalidArguments);
        }
    }
    if (!root || !filename) throw lab::Failure(lab::Error::InvalidArguments);
    if (command == "integrity-read") require_integrity_namespace(*root);
    lab::Reader reader(*root, *filename);
    if (command == "integrity-read") return stream_fixture(reader);
    const auto output = command == "pe-metadata"
        ? lab::pe_metadata_json(lab::parse_pe(reader), *filename, reader.size(), LAB_VERSION)
        : lab::metadata_json({*filename, reader.size()}, LAB_VERSION);
    std::cout << output << std::flush;
    if (!std::cout) throw lab::Failure(lab::Error::Io);
    return 0;
}

int report(lab::Error error) {
    const auto info = lab::diagnostic(error);
    std::cerr << "Error: " << info.code << ": " << info.message << '\n';
    if (error == lab::Error::InvalidArguments) std::cerr << usage;
    return info.exit_code;
}
}

#ifdef _WIN32
int wmain(int argc, wchar_t* argv[]) {
    const auto read_arg = [argv](int index) { return lab::to_utf8(argv[index]); };
#else
int main(int argc, char* argv[]) {
    const auto read_arg = [argv](int index) { return std::string(argv[index]); };
#endif
    try {
        return run(argc, read_arg);
    } catch (const lab::Failure& failure) {
        return report(failure.code);
    } catch (...) {
        return report(lab::Error::Internal);
    }
}
