#include "reader_platform.hpp"
#include "defensive_lab/path_policy.hpp"

#include <cerrno>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <string>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

namespace lab {
namespace {
class Descriptor {
public:
    explicit Descriptor(int fd) noexcept : fd_(fd) {}
    ~Descriptor() { if (fd_ >= 0) close(fd_); }
    Descriptor(Descriptor&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    Descriptor(const Descriptor&) = delete;
    int get() const noexcept { return fd_; }
private:
    int fd_;
};

[[noreturn]] void raise_linux(int error, bool root) {
    switch (error) {
    case EACCES: case EPERM: throw Failure(Error::AccessDenied);
    case ENOENT: throw Failure(root ? Error::InvalidFixtureRoot : Error::NotFound);
    case ENOTDIR: throw Failure(root ? Error::InvalidFixtureRoot : Error::UnsupportedType);
    case EXDEV: case ELOOP: case EAGAIN: throw Failure(Error::UnsafePath);
    default: throw Failure(Error::Io);
    }
}
Descriptor open_scoped(int parent, const std::string& path, std::uint64_t flags,
                       std::uint64_t resolve, bool root) {
    open_how how{flags, 0, resolve};
    // Linux file descriptors are ints. A successful openat2 returns one.
    const auto result = syscall(SYS_openat2, parent, path.c_str(), &how, sizeof(how));
    if (result < 0) raise_linux(errno, root);
    return Descriptor(static_cast<int>(result));
}
struct stat inspect(int fd) {
    struct stat info{};
    if (fstat(fd, &info) != 0) raise_linux(errno, false);
    return info;
}
long filesystem(int fd) {
    struct statfs info{};
    if (fstatfs(fd, &info) != 0) raise_linux(errno, false);
    return info.f_type;
}
}

struct Reader::Platform::State {
    State(Descriptor fd, std::uint64_t bytes, const struct stat& snapshot)
        : file(std::move(fd)), size(bytes), initial(snapshot) {}
    Descriptor file;
    std::uint64_t size;
    struct stat initial;
};

Reader::Platform::Platform(std::string_view root, std::string_view path) {
    relative_path(path);
    absolute_root(root);
    const auto base_fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (base_fd < 0) raise_linux(errno, true);
    const Descriptor base(base_fd);
    const auto fs = static_cast<unsigned long>(filesystem(base.get()));
    if (fs != EXT4_SUPER_MAGIC && fs != XFS_SUPER_MAGIC && fs != BTRFS_SUPER_MAGIC &&
        fs != TMPFS_MAGIC && fs != OVERLAYFS_SUPER_MAGIC) throw Failure(Error::InvalidFixtureRoot);

    constexpr auto confined = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
                              RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    const auto directory = open_scoped(base.get(), std::string(root.substr(1)),
                                       O_PATH | O_DIRECTORY | O_CLOEXEC, confined, true);

    // Pin the identity without opening devices, FIFOs or other active file types.
    const auto pinned = open_scoped(directory.get(), std::string(path), O_PATH | O_CLOEXEC,
                                    confined, false);
    const auto before = inspect(pinned.get());
    if (!S_ISREG(before.st_mode)) throw Failure(Error::UnsupportedType);
    if (before.st_nlink != 1) throw Failure(Error::UnsafePath);
    const auto bytes = checked_nonnegative(before.st_size);
    if (bytes > max_file_size) throw Failure(Error::TooLarge);

    const auto proc_fd = open("/proc/self/fd", O_DIRECTORY | O_PATH | O_CLOEXEC);
    if (proc_fd < 0) raise_linux(errno, false);
    const Descriptor proc(proc_fd);
    if (filesystem(proc.get()) != PROC_SUPER_MAGIC) throw Failure(Error::UnsafePath);
    const auto fd = openat(proc.get(), std::to_string(pinned.get()).c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) raise_linux(errno, false);
    Descriptor readable(fd);
    const auto after = inspect(readable.get());
    if (!S_ISREG(after.st_mode) || after.st_nlink != 1 || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size) {
        throw Failure(Error::UnsafePath);
    }
    state = std::make_unique<State>(std::move(readable), bytes, after);
}

Reader::Platform::~Platform() = default;

void Reader::Platform::verify_unchanged() const {
    const auto now = inspect(state->file.get());
    const auto& start = state->initial;
    if (!S_ISREG(now.st_mode) || now.st_nlink != 1 || now.st_dev != start.st_dev ||
        now.st_ino != start.st_ino || now.st_size != start.st_size ||
        now.st_mtim.tv_sec != start.st_mtim.tv_sec || now.st_mtim.tv_nsec != start.st_mtim.tv_nsec ||
        now.st_ctim.tv_sec != start.st_ctim.tv_sec || now.st_ctim.tv_nsec != start.st_ctim.tv_nsec) {
        throw Failure(Error::InputChanged);
    }
}
std::uint64_t Reader::Platform::measured_size() const noexcept { return state->size; }

std::size_t Reader::Platform::read_some(std::uint64_t offset, std::uint8_t* output, std::size_t length) {
    const auto count = pread(state->file.get(), output, length, static_cast<off_t>(offset));
    if (count < 0) raise_linux(errno, false);
    return static_cast<std::size_t>(count);
}
}
