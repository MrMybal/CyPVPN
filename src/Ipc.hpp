#pragma once
#include "Internal.hpp"
#include <CyPVPN/System.hpp>
#include <atomic>
#include <thread>
#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif
namespace cypvpn::detail {
struct Channel {
#ifdef _WIN32
    HANDLE handle = INVALID_HANDLE_VALUE;
#else
    int handle = -1;
#endif
    Bytes buffer;
    ~Channel() {
        close();
    }
    void close() noexcept {
#ifdef _WIN32
        if (handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
#else
        if (handle >= 0) {
            ::close(handle);
            handle = -1;
        }
#endif
    }
    bool read(Bytes &frame) {
        if (buffer.size() >= 2) {
            std::size_t size = (std::size_t(buffer[0]) << 8) | buffer[1];
            require(size > 0 && size <= 2048, ErrorCode::Invalid, "IPC frame size refused");
            if (buffer.size() >= size + 2) {
                frame.assign(buffer.begin() + 2, buffer.begin() + static_cast<std::ptrdiff_t>(size + 2));
                buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(size + 2));
                return true;
            }
        }
        std::uint8_t data[2048];
#ifdef _WIN32
        DWORD n = 0;
        bool ok = ReadFile(handle, data, sizeof(data), &n, nullptr) != 0;
        if (!ok) {
            auto e = GetLastError();
            if (e == ERROR_NO_DATA || e == ERROR_PIPE_LISTENING)
                return false;
            throw Error(ErrorCode::Closed, "helper pipe closed");
        }
#else
        auto n = recv(handle, data, sizeof(data), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return false;
            throw Error(ErrorCode::Closed, "helper socket read failed");
        }
        require(n != 0, ErrorCode::Closed, "helper socket closed");
#endif
        if (n > 0)
            buffer.insert(buffer.end(), data, data + n);
        require(buffer.size() <= 8192, ErrorCode::Invalid, "IPC buffer limit exceeded");
        if (buffer.size() < 2)
            return false;
        std::size_t size = (std::size_t(buffer[0]) << 8) | buffer[1];
        require(size > 0 && size <= 2048, ErrorCode::Invalid, "IPC frame size refused");
        if (buffer.size() < size + 2)
            return false;
        frame.assign(buffer.begin() + 2, buffer.begin() + static_cast<std::ptrdiff_t>(size + 2));
        buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(size + 2));
        return true;
    }
    void write(std::span<const std::uint8_t> data) {
        require(!data.empty() && data.size() <= 2048, ErrorCode::Invalid, "IPC frame too large");
        Bytes b{static_cast<std::uint8_t>(data.size() >> 8), static_cast<std::uint8_t>(data.size())};
        b.insert(b.end(), data.begin(), data.end());
        std::size_t offset = 0;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (offset < b.size()) {
#ifdef _WIN32
            DWORD n = 0;
            bool ok =
                WriteFile(handle, b.data() + offset, static_cast<DWORD>(b.size() - offset), &n, nullptr) != 0;
            if (!ok && GetLastError() != ERROR_NO_DATA)
                throw Error(ErrorCode::Closed, "helper pipe write failed");
#else
            auto n = send(handle, b.data() + offset, b.size() - offset, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK)
                    throw Error(ErrorCode::Closed, "helper socket write failed");
                n = 0;
            }
#endif
            offset += static_cast<std::size_t>(n);
            require(std::chrono::steady_clock::now() < deadline, ErrorCode::Congested,
                    "helper IPC write timed out");
            if (n == 0)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
};
inline Bytes encode(const SystemRequest &r) {
    r.validate();
    Bytes b{1, 'C', 'P', 'H', 1};
    b.insert(b.end(), r.config.network.begin(), r.config.network.end());
    for (const auto &a : {r.config.ipv4.address, r.config.ipv6.address, r.local.ipv4, r.local.ipv6})
        b.insert(b.end(), a.bytes.begin(), a.bytes.end());
    b.push_back(static_cast<std::uint8_t>(r.config.ipv4.bits));
    b.push_back(static_cast<std::uint8_t>(r.config.ipv6.bits));
    b.push_back(static_cast<std::uint8_t>(r.config.mtu >> 8));
    b.push_back(static_cast<std::uint8_t>(r.config.mtu));
    b.push_back(static_cast<std::uint8_t>(r.transportEndpoints.size()));
    for (const auto &a : r.transportEndpoints) {
        b.push_back(a.v6 ? 1 : 0);
        b.insert(b.end(), a.bytes.begin(), a.bytes.end());
    }
    return b;
}
inline SystemRequest decode(std::span<const std::uint8_t> b) {
    require(b.size() >= 106 && b[0] == 1 && b[1] == 'C' && b[2] == 'P' && b[3] == 'H' && b[4] == 1,
            ErrorCode::Invalid, "invalid helper request version");
    SystemRequest r;
    std::copy_n(b.begin() + 5, 32, r.config.network.begin());
    Address *a[] = {&r.config.ipv4.address, &r.config.ipv6.address, &r.local.ipv4, &r.local.ipv6};
    for (unsigned i = 0; i < 4; ++i) {
        std::copy_n(b.begin() + 37 + 16 * i, 16, a[i]->bytes.begin());
        a[i]->v6 = (i % 2) == 1;
    }
    r.config.ipv4.bits = b[101];
    r.config.ipv6.bits = b[102];
    r.config.mtu = static_cast<std::uint16_t>((unsigned(b[103]) << 8) | b[104]);
    auto n = b[105];
    require(n <= 64 && b.size() == 106 + 17 * std::size_t(n), ErrorCode::Invalid, "invalid helper endpoints");
    for (unsigned i = 0; i < n; ++i) {
        Address addr;
        addr.v6 = b[106 + i * 17] != 0;
        std::copy_n(b.begin() + 107 + i * 17, 16, addr.bytes.begin());
        r.transportEndpoints.push_back(addr);
    }
    r.validate();
    return r;
}
} // namespace cypvpn::detail
