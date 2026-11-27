#pragma once
#include <CyPVPN/CyPVPN.hpp>
#include <cstring>
#include <deque>
#include <mutex>
namespace cypvpn {
bool packetAddresses(std::span<const std::uint8_t>, Address &source, Address &destination);
inline void require(bool ok, ErrorCode code, const std::string &text) {
    if (!ok)
        throw Error(code, text);
}
struct Runtime::Impl {
    void *library{};
    int (*abi)();
    int (*keypair)(std::uint8_t *, std::uint8_t *);
    int (*publicKey)(std::uint8_t *, std::uint8_t *);
    std::uint64_t (*create)(std::uint8_t *, int);
    void (*destroy)(std::uint64_t);
    int (*peer)(std::uint64_t, const char *, const char *, const char *, const char *);
    int (*remove)(std::uint64_t, std::uint8_t *);
    int (*inject)(std::uint64_t, int, std::uint8_t *, std::uint8_t *, int);
    int (*poll)(std::uint64_t, int, std::uint8_t *, std::uint8_t *, int);
    int (*handshakes)(std::uint64_t);
    ~Impl();
};
void secureWriteNew(const std::filesystem::path &, std::span<const std::uint8_t>);
Bytes secureRead(const std::filesystem::path &, std::size_t limit);
void secureErase(void *, std::size_t) noexcept;
template <class T> struct Queue {
    mutable std::mutex mutex;
    std::deque<T> data;
    bool closed{};
    bool push(T p) {
        std::lock_guard lock(mutex);
        if (closed || data.size() >= 256)
            return false;
        data.push_back(std::move(p));
        return true;
    }
    bool pop(T &p) {
        std::lock_guard lock(mutex);
        if (data.empty() || closed)
            return false;
        p = std::move(data.front());
        data.pop_front();
        return true;
    }
    void close() {
        std::lock_guard lock(mutex);
        closed = true;
        data.clear();
    }
};
} // namespace cypvpn
