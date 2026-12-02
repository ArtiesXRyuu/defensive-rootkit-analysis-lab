#include "reader_platform.hpp"
#include "defensive_lab/path_policy.hpp"

#include <windows.h>
#include <winternl.h>
#include <cwchar>
#include <cstring>
#include <iterator>
#include <utility>

namespace lab {
namespace {
class Handle {
public:
    explicit Handle(HANDLE handle) noexcept : handle_(handle) {}
    ~Handle() { if (handle_ && handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_); }
    Handle(Handle&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Handle(const Handle&) = delete;
    HANDLE get() const noexcept { return handle_; }
private:
    HANDLE handle_;
};

[[noreturn]] void raise_windows(DWORD error, bool root) {
    switch (error) {
    case ERROR_ACCESS_DENIED: case ERROR_SHARING_VIOLATION: case ERROR_LOCK_VIOLATION:
        throw Failure(Error::AccessDenied);
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND:
        throw Failure(root ? Error::InvalidFixtureRoot : Error::NotFound);
    case ERROR_DIRECTORY:
        throw Failure(root ? Error::InvalidFixtureRoot : Error::UnsupportedType);
    case ERROR_STOPPED_ON_SYMLINK: case ERROR_CANT_ACCESS_FILE:
    case ERROR_REPARSE_POINT_ENCOUNTERED: case ERROR_INVALID_REPARSE_DATA:
        throw Failure(Error::UnsafePath);
    default:
        throw Failure(Error::Io);
    }
}

void inspect(HANDLE handle, bool directory) {
    FILE_ATTRIBUTE_TAG_INFO tag{};
    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tag, sizeof(tag))) {
        raise_windows(GetLastError(), false);
    }
    constexpr DWORD unsafe = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE |
        FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if ((tag.FileAttributes & unsafe) != 0) throw Failure(Error::UnsafePath);
    const bool is_directory = (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (is_directory != directory || GetFileType(handle) != FILE_TYPE_DISK ||
        (tag.FileAttributes & FILE_ATTRIBUTE_DEVICE) != 0) {
        throw Failure(Error::UnsupportedType);
    }
}

class NativeOpen {
public:
    NativeOpen() {
        const auto library = GetModuleHandleW(L"ntdll.dll");
        if (!library) throw Failure(Error::Internal);
        create_ = load<Create>(library, "NtCreateFile");
        translate_ = load<Translate>(library, "RtlNtStatusToDosError");
    }

    Handle child(HANDLE parent, std::string_view name, bool directory, bool root) const {
        auto wide = to_wide(name);
        const auto bytes = static_cast<USHORT>(wide.size() * sizeof(wchar_t));
        UNICODE_STRING path{bytes, bytes, wide.data()};
        constexpr ULONG case_insensitive = 0x40;
        constexpr ULONG dont_reparse = 0x1000;
        OBJECT_ATTRIBUTES attributes{sizeof(OBJECT_ATTRIBUTES), parent, &path,
                                     case_insensitive | dont_reparse, nullptr, nullptr};
        IO_STATUS_BLOCK status_block{};
        HANDLE raw = nullptr;
        constexpr ULONG file_open = 1;
        constexpr ULONG directory_file = 0x1;
        constexpr ULONG synchronous = 0x20;
        constexpr ULONG open_reparse_point = 0x00200000;
        constexpr ULONG open_no_recall = 0x00400000;
        const auto options = synchronous | open_reparse_point |
                             (directory ? directory_file : open_no_recall);
        const auto access = FILE_READ_ATTRIBUTES | SYNCHRONIZE |
                            (directory ? FILE_TRAVERSE : FILE_READ_DATA);
        const auto share = FILE_SHARE_READ | (directory ? FILE_SHARE_WRITE : 0U);
        const auto status = create_(&raw, access, &attributes, &status_block, nullptr, 0, share,
                                    file_open, options, nullptr, 0);
        if (status < 0) raise_windows(translate_(status), root);
        Handle handle(raw);
        inspect(handle.get(), directory);
        return handle;
    }

private:
    using Create = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                                   PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
    using Translate = ULONG(NTAPI*)(NTSTATUS);
    template<class Function>
    static Function load(HMODULE library, const char* symbol) {
        // GetProcAddress returns a callable function address with the signature supplied here.
#pragma warning(suppress: 4191)
        const auto function = reinterpret_cast<Function>(GetProcAddress(library, symbol));
        if (!function) throw Failure(Error::Internal);
        return function;
    }
    Create create_{};
    Translate translate_{};
};

Handle open_volume(char drive) {
    const wchar_t drive_path[] = {static_cast<wchar_t>(drive), L':', L'\\', L'\0'};
    if (GetDriveTypeW(drive_path) != DRIVE_FIXED) throw Failure(Error::InvalidFixtureRoot);
    wchar_t volume[MAX_PATH]{};
    if (!GetVolumeNameForVolumeMountPointW(drive_path, volume, MAX_PATH)) {
        throw Failure(Error::InvalidFixtureRoot);
    }
    const auto open_directory = [](const wchar_t* path) {
        const auto raw = CreateFileW(path, FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                     FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT |
                                         FILE_FLAG_OPEN_NO_RECALL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) raise_windows(GetLastError(), true);
        Handle handle(raw);
        inspect(handle.get(), true);
        return handle;
    };
    auto result = open_directory(volume);
    const auto drive_handle = open_directory(drive_path);
    FILE_ID_INFO by_volume{}, by_drive{};
    if (!GetFileInformationByHandleEx(result.get(), FileIdInfo, &by_volume, sizeof(by_volume)) ||
        !GetFileInformationByHandleEx(drive_handle.get(), FileIdInfo, &by_drive, sizeof(by_drive)) ||
        by_volume.VolumeSerialNumber != by_drive.VolumeSerialNumber ||
        std::memcmp(by_volume.FileId.Identifier, by_drive.FileId.Identifier,
                    sizeof(by_volume.FileId.Identifier)) != 0) {
        throw Failure(Error::InvalidFixtureRoot);
    }
    wchar_t filesystem[32]{};
    if (!GetVolumeInformationByHandleW(result.get(), nullptr, 0, nullptr, nullptr, nullptr,
                                       filesystem, static_cast<DWORD>(std::size(filesystem))) ||
        std::wcscmp(filesystem, L"NTFS") != 0) throw Failure(Error::InvalidFixtureRoot);
    return result;
}
}

struct Reader::Platform::State {
    std::vector<Handle> directories;
    std::unique_ptr<Handle> file;
    std::uint64_t size = 0;
    FILE_BASIC_INFO basic{};
    FILE_ID_INFO identity{};
};

Reader::Platform::Platform(std::string_view root, std::string_view path)
    : state(std::make_unique<State>()) {
    const auto parts = relative_path(path);
    const auto root_parts = absolute_root(root);
    const NativeOpen opener;
    auto& directories = state->directories;
    directories.push_back(open_volume(root.front()));
    std::string root_name;
    for (const auto component : root_parts) {
        if (!root_name.empty()) root_name += '\\';
        root_name.append(component);
    }
    // The kernel resolves the full root name in one operation relative to the volume handle.
    // OBJ_DONT_REPARSE forbids intermediate redirections without separately opening ancestors.
    directories.push_back(opener.child(directories.back().get(), root_name, true, true));
    for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
        directories.push_back(opener.child(directories.back().get(), parts[i], true, false));
    }
    auto file = opener.child(directories.back().get(), parts.back(), false, false);
    FILE_STANDARD_INFO info{};
    if (!GetFileInformationByHandleEx(file.get(), FileStandardInfo, &info, sizeof(info))) {
        raise_windows(GetLastError(), false);
    }
    if (info.DeletePending || info.NumberOfLinks != 1) throw Failure(Error::UnsafePath);
    state->size = checked_nonnegative(info.EndOfFile.QuadPart);
    if (!GetFileInformationByHandleEx(file.get(), FileBasicInfo, &state->basic, sizeof(state->basic)) ||
        !GetFileInformationByHandleEx(file.get(), FileIdInfo, &state->identity, sizeof(state->identity))) {
        raise_windows(GetLastError(), false);
    }
    state->file = std::make_unique<Handle>(std::move(file));
}

Reader::Platform::~Platform() = default;

void Reader::Platform::verify_unchanged() const {
    const auto handle = state->file->get();
    inspect(handle, false);
    FILE_STANDARD_INFO info{};
    FILE_BASIC_INFO basic{};
    FILE_ID_INFO identity{};
    if (!GetFileInformationByHandleEx(handle, FileStandardInfo, &info, sizeof(info)) ||
        !GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, sizeof(basic)) ||
        !GetFileInformationByHandleEx(handle, FileIdInfo, &identity, sizeof(identity))) {
        raise_windows(GetLastError(), false);
    }
    if (info.DeletePending || info.NumberOfLinks != 1 || checked_nonnegative(info.EndOfFile.QuadPart) != state->size ||
        basic.ChangeTime.QuadPart != state->basic.ChangeTime.QuadPart ||
        basic.LastWriteTime.QuadPart != state->basic.LastWriteTime.QuadPart ||
        identity.VolumeSerialNumber != state->identity.VolumeSerialNumber ||
        std::memcmp(identity.FileId.Identifier, state->identity.FileId.Identifier,
                    sizeof(identity.FileId.Identifier)) != 0) throw Failure(Error::InputChanged);
}

std::uint64_t Reader::Platform::measured_size() const noexcept { return state->size; }

std::size_t Reader::Platform::read_some(std::uint64_t offset, std::uint8_t* output, std::size_t length) {
    const auto handle = state->file->get();
    // The shared reader caps positions at 16 MiB and operations at 64 KiB.
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(handle, position, nullptr, FILE_BEGIN)) raise_windows(GetLastError(), false);
    DWORD count{};
    if (!ReadFile(handle, output, static_cast<DWORD>(length), &count, nullptr)) {
        const auto error = GetLastError();
        if (error == ERROR_HANDLE_EOF) return 0;
        raise_windows(error, false);
    }
    return count;
}
}
