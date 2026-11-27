#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include "../src/Internal.hpp"
#include "Support.hpp"
#include <CyPVPN/System.hpp>
#include <cstdlib>
#include <fstream>
using namespace cypvpn;
struct Stack : IInterface {
    std::shared_ptr<Runtime::Impl> runtime;
    std::uint64_t handle{};
    std::uint64_t (*create)(const char *, const char *);
    void (*destroy)(std::uint64_t);
    int (*inject)(std::uint64_t, const std::uint8_t *, int);
    int (*poll)(std::uint64_t, std::uint8_t *);
    Stack(const Runtime &r, const Peer &p) : runtime(r.impl) {
#ifdef _WIN32
        auto symbol = [&](const char *n) {
            return reinterpret_cast<void *>(GetProcAddress(static_cast<HMODULE>(runtime->library), n));
        };
#else
        auto symbol = [&](const char *n) { return dlsym(runtime->library, n); };
#endif
#define LOAD(field, name)                                                                                    \
    field = reinterpret_cast<decltype(field)>(symbol(name));                                                 \
    check(field != nullptr, "test stack symbol missing")
        LOAD(create, "cypvpn_teststack_create");
        LOAD(destroy, "cypvpn_teststack_close");
        LOAD(inject, "cypvpn_teststack_inject");
        LOAD(poll, "cypvpn_teststack_poll");
#undef LOAD
        handle = create(p.ipv4.str().c_str(), p.ipv6.str().c_str());
        check(handle != 0, "test TCP/IP stack creation failed");
    }
    ~Stack() override {
        close();
    }
    void close() noexcept override {
        if (handle) {
            destroy(handle);
            handle = 0;
        }
    }
    bool read(Bytes &b) override {
        b.resize(2048);
        int n = poll(handle, b.data());
        b.resize(n > 0 ? static_cast<std::size_t>(n) : 0);
        return n > 0;
    }
    bool write(std::span<const std::uint8_t> b) override {
        return inject(handle, b.data(), static_cast<int>(b.size())) == 0;
    }
};
void echo(const Address &remote, bool udp) {
#ifdef _WIN32
    auto socketHandle = socket(remote.v6 ? AF_INET6 : AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    check(socketHandle != INVALID_SOCKET, "socket creation failed");
    DWORD timeout = 6000;
    setsockopt(socketHandle, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char *>(&timeout),
               sizeof(timeout));
    setsockopt(socketHandle, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char *>(&timeout),
               sizeof(timeout));
#else
    auto socketHandle = socket(remote.v6 ? AF_INET6 : AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    check(socketHandle >= 0, "socket creation failed");
    timeval timeout{6, 0};
    setsockopt(socketHandle, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(socketHandle, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
#endif
    sockaddr_storage storage{};
    socklen_t length;
    if (remote.v6) {
        auto &a = reinterpret_cast<sockaddr_in6 &>(storage);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons(udp ? 9998 : 9999);
        std::memcpy(&a.sin6_addr, remote.bytes.data(), 16);
        length = sizeof(a);
    } else {
        auto &a = reinterpret_cast<sockaddr_in &>(storage);
        a.sin_family = AF_INET;
        a.sin_port = htons(udp ? 9998 : 9999);
        std::memcpy(&a.sin_addr, remote.bytes.data(), 4);
        length = sizeof(a);
    }
    check(::connect(socketHandle, reinterpret_cast<sockaddr *>(&storage), length) == 0,
          "ordinary OS socket connection failed");
    Bytes payload(udp ? 1200 : 16384, 0x76), out(payload.size());
    std::size_t offset = 0;
    while (offset < payload.size()) {
        auto n = ::send(socketHandle, reinterpret_cast<const char *>(payload.data() + offset),
                        static_cast<int>(payload.size() - offset), 0);
        check(n > 0, "OS socket send failed");
        offset += static_cast<std::size_t>(n);
    }
    offset = 0;
    while (offset < out.size()) {
        auto n = recv(socketHandle, reinterpret_cast<char *>(out.data() + offset),
                      static_cast<int>(out.size() - offset), 0);
        check(n > 0, "OS socket receive failed");
        offset += static_cast<std::size_t>(n);
    }
    check(out == payload, "OS socket payload changed");
#ifdef _WIN32
    closesocket(socketHandle);
#else
    ::close(socketHandle);
#endif
    std::cout << (udp ? "UDP " : "TCP ") << remote.str()
              << " via OS socket + native TUN + WireGuard + CyTransport: PASS\n";
}
int main(int argc, char **argv) {
    try {
        check(std::getenv("CYPVPN_ISOLATED_TEST_VM") != nullptr,
              "run system tests only in an isolated VM/network namespace (CYPVPN_ISOLATED_TEST_VM=1)");
        check(argc == 4, "usage: cypvpn_system_tests <test bridge> <IPC endpoint> <state directory>");
#ifdef _WIN32
        WSADATA ws{};
        check(WSAStartup(MAKEWORD(2, 2), &ws) == 0, "Winsock init failed");
        auto pid = _getpid();
#else
        auto pid = getpid();
#endif
        Runtime runtime(std::filesystem::absolute(argv[1]));
        auto dir = std::filesystem::path(argv[3]);
        {
            std::ofstream out(dir / "client.pid");
            out << pid;
        }
        std::uint32_t helperPid = 0;
        eventually(
            [&] {
                std::ifstream in(dir / "helper.pid");
                return bool(in >> helperPid) && helperPid > 0;
            },
            "helper PID was not supplied", 20000ms);
        auto hub = cytransport::loopback::createLoopbackHub();
        auto a = cytransport::loopback::createLoopbackBackend(
            hub, cytransport::loopback::makeLoopbackPeerId("system-local"));
        auto b = cytransport::loopback::createLoopbackBackend(
            hub, cytransport::loopback::makeLoopbackPeerId("system-remote"));
        check(bool(a->listen()) && bool(b->listen()), "listen failed");
        auto ia = Identity::generate(runtime), ib = Identity::generate(runtime);
        Config c;
        c.network[0] = 0x7d;
        c.ipv4 = Prefix::parse("10.253.77.0/24");
        c.ipv6 = Prefix::parse("fd7d:77::/64");
        c.peers = {{idOf(a->localPeerId()), ia.publicKey, Address::parse("10.253.77.1"),
                    Address::parse("fd7d:77::1")},
                   {idOf(b->localPeerId()), ib.publicKey, Address::parse("10.253.77.2"),
                    Address::parse("fd7d:77::2")}};
        auto system = SystemInterface::connect(argv[2], helperPid, SystemRequest{c, c.peers[0], {}});
        auto stack = std::make_shared<Stack>(runtime, c.peers[1]);
        auto ta = std::make_shared<TransportAdapter>(), tb = std::make_shared<TransportAdapter>();
        Node va(runtime, c.peers[0].id, ia, c, ta, system), vb(runtime, c.peers[1].id, ib, c, tb, stack);
        struct Observer : cytransport::ISessionObserver {
            std::shared_ptr<TransportAdapter> t;
            void onSessionOpened(const std::shared_ptr<cytransport::IPeerSession> &s) override {
                t->attach(s);
            }
            void onSessionClosed(const std::shared_ptr<cytransport::IPeerSession> &,
                                 cytransport::TransportError) override {}
        };
        auto obs = std::make_shared<Observer>();
        obs->t = tb;
        b->addSessionObserver(obs);
        ta->attach(connect(a, b->localPeerId()));
        echo(c.peers[1].ipv4, false);
        echo(c.peers[1].ipv4, true);
        echo(c.peers[1].ipv6, false);
        echo(c.peers[1].ipv6, true);
        check(system->error().empty(), "system interface failed");
        const auto *crashMode = std::getenv("CYPVPN_TEST_CRASH_HELPER");
        if (crashMode && *crashMode) {
            {
                std::ofstream signal(dir / "crash.ready");
                signal << "ready\n";
            }
            eventually([&] { return !system->error().empty(); }, "helper crash was not detected");
        }
        va.stop();
        vb.stop();
        a->shutdown();
        b->shutdown();
        std::cout << "System test complete; helper must now remove its own interface and routes.\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
