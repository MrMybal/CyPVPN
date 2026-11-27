#include "Internal.hpp"
#include <algorithm>
#include <set>
#include <sstream>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif
namespace cypvpn {
Address Address::parse(const std::string &s) {
    Address a;
    a.v6 = s.find(':') != std::string::npos;
    require(inet_pton(a.v6 ? AF_INET6 : AF_INET, s.c_str(), a.bytes.data()) == 1, ErrorCode::Invalid,
            "invalid IP address");
    return a;
}
std::string Address::str() const {
    char s[INET6_ADDRSTRLEN]{};
    require(inet_ntop(v6 ? AF_INET6 : AF_INET, bytes.data(), s, sizeof(s)) != nullptr, ErrorCode::System,
            "IP formatting failed");
    return s;
}
Prefix Prefix::parse(const std::string &s) {
    auto pos = s.find('/');
    require(pos != s.npos && pos + 1 < s.size(), ErrorCode::Invalid, "prefix requires CIDR length");
    auto a = Address::parse(s.substr(0, pos));
    unsigned bits = 0;
    for (char c : s.substr(pos + 1)) {
        require(c >= '0' && c <= '9', ErrorCode::Invalid, "invalid prefix length");
        bits = bits * 10 + unsigned(c - '0');
        require(bits <= 128, ErrorCode::Invalid, "prefix too long");
    }
    require(bits <= (a.v6 ? 128u : 32u), ErrorCode::Invalid, "prefix too long");
    for (unsigned i = bits; i < (a.v6 ? 128u : 32u); ++i)
        require((a.bytes[i / 8] & (0x80 >> (i % 8))) == 0, ErrorCode::Invalid, "prefix must be canonical");
    return {a, bits};
}
bool Prefix::contains(const Address &a) const {
    if (a.v6 != address.v6)
        return false;
    for (unsigned i = 0; i < bits; ++i)
        if (((a.bytes[i / 8] ^ address.bytes[i / 8]) & (0x80 >> (i % 8))) != 0)
            return false;
    return true;
}
bool Prefix::overlaps(const Prefix &p) const {
    return contains(p.address) || p.contains(address);
}
std::string Prefix::str() const {
    return address.str() + "/" + std::to_string(bits);
}
static void validatePrefixes(const Prefix &a, const Prefix &b) {
    require(Prefix::parse(a.str()).address == a.address && Prefix::parse(b.str()).address == b.address,
            ErrorCode::Invalid, "noncanonical prefix");
    require(!a.address.v6 && b.address.v6 && a.bits >= 16 && a.bits <= 24 && b.bits == 64, ErrorCode::Invalid,
            "v1 requires IPv4 /16../24 and IPv6 /64");
    bool priv = Prefix::parse("10.0.0.0/8").contains(a.address) ||
                Prefix::parse("172.16.0.0/12").contains(a.address) ||
                Prefix::parse("192.168.0.0/16").contains(a.address);
    require(priv && (b.address.bytes[0] & 0xfe) == 0xfc, ErrorCode::Invalid,
            "VPN prefixes must be RFC1918 and IPv6 ULA");
}
void Config::validate() const {
    validatePrefixes(ipv4, ipv6);
    require(network != Id{} && revision > 0 && peers.size() <= 64 && mtu >= 1280 && mtu <= 1420,
            ErrorCode::Invalid, "invalid network, revision, peer count or MTU");
    std::set<Id> ids, keys;
    std::set<Address> addresses;
    for (const auto &p : peers) {
        require(p.id != Id{} && p.publicKey != Key{} && ids.insert(p.id).second &&
                    keys.insert(p.publicKey).second,
                ErrorCode::Conflict, "duplicate/empty peer identity or key");
        require(Address::parse(p.ipv4.str()) == p.ipv4 && Address::parse(p.ipv6.str()) == p.ipv6 &&
                    !p.ipv4.v6 && p.ipv6.v6 && ipv4.contains(p.ipv4) && ipv6.contains(p.ipv6),
                ErrorCode::Invalid, "peer address outside VPN prefixes or malformed");
        require(p.ipv4 != ipv4.address && p.ipv6 != ipv6.address && addresses.insert(p.ipv4).second &&
                    addresses.insert(p.ipv6).second,
                ErrorCode::Conflict, "duplicate or prefix-base address");
        auto broadcast = ipv4.address;
        for (unsigned i = ipv4.bits; i < 32; ++i)
            broadcast.bytes[i / 8] |= static_cast<std::uint8_t>(0x80 >> (i % 8));
        require(p.ipv4 != broadcast, ErrorCode::Invalid, "IPv4 broadcast address refused");
    }
}
struct AddressPool::Impl {
    std::filesystem::path file;
    Prefix v4, v6;
    std::vector<Peer> leases;
#ifdef _WIN32
    HANDLE lock = INVALID_HANDLE_VALUE;
#else
    int lock = -1;
#endif
    ~Impl() {
#ifdef _WIN32
        if (lock != INVALID_HANDLE_VALUE)
            CloseHandle(lock);
#else
        if (lock >= 0)
            close(lock);
#endif
    }
    void save(const Peer &p) {
        auto line = hex(p.id) + " " + hex(p.publicKey) + " " + p.ipv4.str() + " " + p.ipv6.str() + "\n";
        require(std::filesystem::file_size(file) + line.size() <= 1024 * 1024, ErrorCode::Conflict,
                "lease journal limit reached; administrative recovery required");
#ifdef _WIN32
        HANDLE h = CreateFileW(file.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_FLAG_WRITE_THROUGH, nullptr);
        require(h != INVALID_HANDLE_VALUE, ErrorCode::System, "lease journal open failed");
        DWORD n = 0;
        bool ok = WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &n, nullptr) &&
                  n == line.size() && FlushFileBuffers(h);
        CloseHandle(h);
#else
        int fd = open(file.c_str(), O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);
        require(fd >= 0, ErrorCode::System, "lease journal open failed");
        bool ok = write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size()) && fsync(fd) == 0;
        close(fd);
#endif
        require(ok, ErrorCode::System, "lease journal write failed; recovery required");
    }
};
AddressPool::AddressPool(std::filesystem::path f, Prefix a, Prefix b) : impl(std::make_unique<Impl>()) {
    validatePrefixes(a, b);
    impl->file = std::move(f);
    impl->v4 = a;
    impl->v6 = b;
    auto lockPath = impl->file;
    lockPath += ".lock";
#ifdef _WIN32
    impl->lock = CreateFileW(lockPath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    require(impl->lock != INVALID_HANDLE_VALUE, ErrorCode::Conflict, "lease ledger already in use");
#else
    impl->lock = open(lockPath.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    require(impl->lock >= 0 && flock(impl->lock, LOCK_EX | LOCK_NB) == 0, ErrorCode::Conflict,
            "lease ledger already in use");
#endif
    std::string header = "CPV1 " + a.str() + " " + b.str() + "\n";
    if (!std::filesystem::exists(impl->file))
        secureWriteNew(impl->file, {reinterpret_cast<const std::uint8_t *>(header.data()), header.size()});
    auto raw = secureRead(impl->file, 1024 * 1024);
    std::string s(raw.begin(), raw.end());
    require(s.starts_with(header) && s.back() == '\n', ErrorCode::Invalid,
            "lease journal damaged or prefixes changed");
    std::istringstream in(s.substr(header.size()));
    std::string id, key, v4, v6;
    while (in >> id) {
        require(bool(in >> key >> v4 >> v6), ErrorCode::Invalid, "truncated lease journal");
        Peer p{unhex(id), unhex(key), Address::parse(v4), Address::parse(v6)};
        auto it = std::find_if(impl->leases.begin(), impl->leases.end(),
                               [&](const Peer &x) { return x.id == p.id; });
        if (it == impl->leases.end())
            impl->leases.push_back(p);
        else {
            require(it->ipv4 == p.ipv4 && it->ipv6 == p.ipv6, ErrorCode::Conflict,
                    "lease address changed in journal");
            *it = p;
        }
    }
    Config c;
    c.network[0] = 1;
    c.ipv4 = a;
    c.ipv6 = b;
    c.peers = impl->leases;
    c.validate();
}
AddressPool::~AddressPool() = default;
Peer AddressPool::allocate(const Id &id, const Key &key) {
    for (const auto &p : impl->leases)
        if (p.id == id) {
            require(p.publicKey == key, ErrorCode::Conflict,
                    "key already pinned; explicit rotation required");
            return p;
        }
    require(impl->leases.size() < 64 && id != Id{} && key != Key{}, ErrorCode::Invalid,
            "lease budget exhausted or empty identity");
    for (const auto &p : impl->leases)
        require(p.publicKey != key, ErrorCode::Conflict, "key already belongs to another peer");
    for (unsigned i = 1; i < 65535; ++i) {
        Peer p{id, key, impl->v4.address, impl->v6.address};
        p.ipv4.bytes[2] |= static_cast<std::uint8_t>(i >> 8);
        p.ipv4.bytes[3] = static_cast<std::uint8_t>(i);
        p.ipv6.bytes[14] = static_cast<std::uint8_t>(i >> 8);
        p.ipv6.bytes[15] = static_cast<std::uint8_t>(i);
        if (!impl->v4.contains(p.ipv4))
            break;
        bool used = false;
        for (const auto &x : impl->leases)
            used |= x.ipv4 == p.ipv4 || x.ipv6 == p.ipv6;
        if (used)
            continue;
        Config c;
        c.network[0] = 1;
        c.ipv4 = impl->v4;
        c.ipv6 = impl->v6;
        c.peers = impl->leases;
        c.peers.push_back(p);
        c.validate();
        impl->save(p);
        impl->leases.push_back(p);
        return p;
    }
    throw Error(ErrorCode::Conflict, "address pool exhausted");
}
void AddressPool::rotateKey(const Id &id, const Key &key) {
    require(key != Key{}, ErrorCode::Invalid, "empty key");
    for (const auto &p : impl->leases)
        require(p.id == id || p.publicKey != key, ErrorCode::Conflict, "key already allocated");
    for (auto &p : impl->leases)
        if (p.id == id) {
            auto next = p;
            next.publicKey = key;
            impl->save(next);
            p = next;
            return;
        }
    throw Error(ErrorCode::Invalid, "unknown lease");
}
} // namespace cypvpn
