#include "Internal.hpp"
#include <fstream>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
namespace cypvpn {
void secureErase(void *p, std::size_t n) noexcept {
    volatile auto *b = static_cast<volatile unsigned char *>(p);
    while (n--)
        *b++ = 0;
}
std::string hex(const Id &id) {
    constexpr char h[] = "0123456789abcdef";
    std::string s;
    for (auto b : id) {
        s += h[b >> 4];
        s += h[b & 15];
    }
    return s;
}
Id unhex(const std::string &s) {
    require(s.size() == 64, ErrorCode::Invalid, "identifier must have 64 hex digits");
    Id id{};
    auto n = [](char c) {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        throw Error(ErrorCode::Invalid, "invalid hex");
    };
    for (std::size_t i = 0; i < 32; ++i)
        id[i] = static_cast<std::uint8_t>((n(s[i * 2]) << 4) | n(s[i * 2 + 1]));
    return id;
}
Runtime::Runtime(const std::filesystem::path &path) : impl(std::make_shared<Impl>()) {
    require(path.is_absolute(), ErrorCode::Invalid, "bridge path must be absolute");
#ifdef _WIN32
    impl->library = LoadLibraryExW(path.c_str(), nullptr,
                                   LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    auto symbol = [&](const char *n) {
        return reinterpret_cast<void *>(GetProcAddress(static_cast<HMODULE>(impl->library), n));
    };
#else
    impl->library = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE);
    auto symbol = [&](const char *n) { return dlsym(impl->library, n); };
#endif
    require(impl->library != nullptr, ErrorCode::System, "cannot load WireGuard bridge");
#define LOAD(field, name)                                                                                    \
    impl->field = reinterpret_cast<decltype(impl->field)>(symbol(name));                                     \
    require(impl->field != nullptr, ErrorCode::Unsupported, "missing bridge symbol " name)
    LOAD(abi, "cypvpn_abi_version");
    require(impl->abi() == 1, ErrorCode::Unsupported, "unsupported bridge ABI");
    LOAD(keypair, "cypvpn_keypair");
    LOAD(publicKey, "cypvpn_public_key");
    LOAD(create, "cypvpn_create");
    LOAD(destroy, "cypvpn_destroy");
    LOAD(peer, "cypvpn_peer");
    LOAD(remove, "cypvpn_remove");
    LOAD(inject, "cypvpn_inject");
    LOAD(poll, "cypvpn_poll");
    LOAD(handshakes, "cypvpn_handshakes");
#ifdef _WIN32
    // A Go shared runtime has process-lifetime threads and must never be unmapped by FreeLibrary.
    HMODULE pinned{};
    require(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, path.c_str(), &pinned) != 0, ErrorCode::System,
            "cannot pin Go runtime module");
#endif
#undef LOAD
}
Runtime::~Runtime() = default;
Runtime::Impl::~Impl() {
    if (library) {
#ifdef _WIN32
        FreeLibrary(static_cast<HMODULE>(library));
#else
        dlclose(library);
#endif
    }
}
Identity Identity::generate(const Runtime &r) {
    Identity i;
    require(r.impl->keypair(i.privateKey.data(), i.publicKey.data()) == 0, ErrorCode::System,
            "key generation failed");
    return i;
}
Identity::~Identity() {
    secureErase(privateKey.data(), privateKey.size());
}
Identity Identity::loadOrCreate(const Runtime &r, const std::filesystem::path &p) {
    require(!p.empty(), ErrorCode::Invalid, "empty key path");
    if (!std::filesystem::exists(p)) {
        auto i = generate(r);
        try {
            secureWriteNew(p, i.privateKey);
        } catch (const Error &) {
            if (!std::filesystem::exists(p))
                throw;
        }
    }
    auto data = secureRead(p, 32);
    require(data.size() == 32, ErrorCode::Invalid, "invalid private key length");
    Identity i;
    std::copy(data.begin(), data.end(), i.privateKey.begin());
    secureErase(data.data(), data.size());
    require(r.impl->publicKey(i.privateKey.data(), i.publicKey.data()) == 0, ErrorCode::Invalid,
            "invalid private key");
    return i;
}
#ifdef _WIN32
void secureWriteNew(const std::filesystem::path &p, std::span<const std::uint8_t> b) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)(A;;FA;;;SY)",
                                                                 SDDL_REVISION_1, &sd, nullptr) != 0,
            ErrorCode::System, "key ACL failed");
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, &sa, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr);
    LocalFree(sd);
    require(h != INVALID_HANDLE_VALUE, ErrorCode::System, "exclusive secure file creation failed");
    DWORD n = 0;
    bool ok = WriteFile(h, b.data(), static_cast<DWORD>(b.size()), &n, nullptr) && n == b.size() &&
              FlushFileBuffers(h);
    CloseHandle(h);
    require(ok, ErrorCode::System, "secure write failed");
}
Bytes secureRead(const std::filesystem::path &p, std::size_t limit) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    require(h != INVALID_HANDLE_VALUE, ErrorCode::System, "cannot read secure file");
    try {
        BY_HANDLE_FILE_INFORMATION info{};
        require(GetFileInformationByHandle(h, &info) &&
                    !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT),
                ErrorCode::Unauthorized, "symlink key refused");
        PSID owner = nullptr;
        PACL acl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        require(GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                &owner, nullptr, &acl, nullptr, &sd) == ERROR_SUCCESS,
                ErrorCode::System, "cannot inspect key ACL");
        HANDLE token = nullptr;
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token);
        DWORD size = 0;
        GetTokenInformation(token, TokenUser, nullptr, 0, &size);
        Bytes storage(size);
        bool tokenOk = GetTokenInformation(token, TokenUser, storage.data(), size, &size) != 0;
        CloseHandle(token);
        bool safe =
            tokenOk && EqualSid(owner, reinterpret_cast<TOKEN_USER *>(storage.data())->User.Sid) && acl;
        for (DWORD i = 0; safe && i < acl->AceCount; ++i) {
            void *raw = nullptr;
            GetAce(acl, i, &raw);
            auto *ace = static_cast<ACCESS_ALLOWED_ACE *>(raw);
            if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE) {
                auto sid = reinterpret_cast<PSID>(&ace->SidStart);
                safe = EqualSid(sid, owner) || IsWellKnownSid(sid, WinCreatorOwnerRightsSid) ||
                       IsWellKnownSid(sid, WinLocalSystemSid);
            }
        }
        LocalFree(sd);
        require(safe, ErrorCode::Unauthorized, "key file owner/ACL is not private");
        LARGE_INTEGER n{};
        require(GetFileSizeEx(h, &n) && n.QuadPart >= 0 && static_cast<std::uint64_t>(n.QuadPart) <= limit,
                ErrorCode::Invalid, "secure file too large");
        Bytes b(static_cast<std::size_t>(n.QuadPart));
        DWORD read = 0;
        require(ReadFile(h, b.data(), static_cast<DWORD>(b.size()), &read, nullptr) && read == b.size(),
                ErrorCode::System, "secure read failed");
        CloseHandle(h);
        return b;
    } catch (...) {
        CloseHandle(h);
        throw;
    }
}
#else
void secureWriteNew(const std::filesystem::path &p, std::span<const std::uint8_t> b) {
    int fd = open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    require(fd >= 0, ErrorCode::System, "exclusive key creation failed");
    std::size_t n = 0;
    while (n < b.size()) {
        auto v = write(fd, b.data() + n, b.size() - n);
        if (v <= 0) {
            close(fd);
            throw Error(ErrorCode::System, "secure write failed");
        }
        n += static_cast<std::size_t>(v);
    }
    bool ok = fsync(fd) == 0;
    close(fd);
    require(ok, ErrorCode::System, "key sync failed");
}
Bytes secureRead(const std::filesystem::path &p, std::size_t limit) {
    int fd = open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    require(fd >= 0, ErrorCode::System, "secure open failed");
    struct stat s {};
    bool ok = fstat(fd, &s) == 0 && S_ISREG(s.st_mode) && s.st_uid == getuid() && (s.st_mode & 077) == 0 &&
              s.st_size >= 0 && static_cast<std::uint64_t>(s.st_size) <= limit;
    if (!ok) {
        close(fd);
        throw Error(ErrorCode::Unauthorized, "unsafe key owner, permissions or size");
    }
    Bytes b(static_cast<std::size_t>(s.st_size));
    std::size_t n = 0;
    while (n < b.size()) {
        auto v = read(fd, b.data() + n, b.size() - n);
        if (v <= 0) {
            close(fd);
            throw Error(ErrorCode::System, "secure read failed");
        }
        n += static_cast<std::size_t>(v);
    }
    close(fd);
    return b;
}
#endif
} // namespace cypvpn
