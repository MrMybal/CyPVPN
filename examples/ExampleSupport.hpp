#pragma once
#include <CyPVPN/Transport.hpp>
#include <CyTransport/Loopback/LoopbackBackend.hpp>
#include <future>
#include <iostream>
#include <thread>
using namespace std::chrono_literals;
inline void check(bool v, const char *message) {
    if (!v)
        throw std::runtime_error(message);
}
template <class F> void eventually(F f, const char *msg, std::chrono::milliseconds limit = 6000ms) {
    auto end = std::chrono::steady_clock::now() + limit;
    while (!f()) {
        if (std::chrono::steady_clock::now() > end)
            throw std::runtime_error(msg);
        std::this_thread::sleep_for(5ms);
    }
}
inline cypvpn::Id idOf(const cytransport::PeerId &p) {
    cypvpn::Id id;
    std::copy(p.bytes().begin(), p.bytes().end(), id.begin());
    return id;
}
inline cypvpn::Bytes ipv4(const cypvpn::Address &src, const cypvpn::Address &dst, std::size_t size = 1280) {
    cypvpn::Bytes p(size, 0x42);
    p[0] = 0x45;
    p[1] = 0;
    p[2] = static_cast<std::uint8_t>(size >> 8);
    p[3] = static_cast<std::uint8_t>(size);
    p[6] = p[7] = 0;
    p[8] = 64;
    p[9] = 253;
    p[10] = p[11] = 0;
    std::copy_n(src.bytes.begin(), 4, p.begin() + 12);
    std::copy_n(dst.bytes.begin(), 4, p.begin() + 16);
    return p;
}
inline cypvpn::Bytes ipv6(const cypvpn::Address &src, const cypvpn::Address &dst) {
    cypvpn::Bytes p(1280, 0x63);
    p[0] = 0x60;
    p[1] = p[2] = p[3] = 0;
    p[4] = 4;
    p[5] = 216;
    p[6] = 253;
    p[7] = 64;
    std::copy(src.bytes.begin(), src.bytes.end(), p.begin() + 8);
    std::copy(dst.bytes.begin(), dst.bytes.end(), p.begin() + 24);
    return p;
}
template <class F> void rejects(F f, cypvpn::ErrorCode code) {
    try {
        f();
    } catch (const cypvpn::Error &e) {
        check(e.code == code, "wrong error code");
        return;
    }
    throw std::runtime_error("operation should have been refused");
}
inline std::shared_ptr<cytransport::IPeerSession>
connect(const std::shared_ptr<cytransport::ITransportBackend> &a, const cytransport::PeerId &b) {
    auto promise = std::make_shared<std::promise<std::shared_ptr<cytransport::IPeerSession>>>();
    auto f = promise->get_future();
    auto accepted = a->connect({.peer = b}, [promise](auto r) {
        if (r)
            promise->set_value(*r);
        else
            promise->set_exception(std::make_exception_ptr(std::runtime_error("connection failed")));
    });
    check(bool(accepted), "connection request rejected");
    check(f.wait_for(5s) == std::future_status::ready, "connect timeout");
    return f.get();
}
