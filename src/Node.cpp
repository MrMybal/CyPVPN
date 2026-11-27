#include "Internal.hpp"
#include <algorithm>
#include <atomic>
#include <thread>
namespace cypvpn {
struct MemoryInterface::Impl {
    Queue<Bytes> input, output;
};
MemoryInterface::MemoryInterface() : impl(std::make_unique<Impl>()) {}
MemoryInterface::~MemoryInterface() = default;
bool MemoryInterface::inject(std::span<const std::uint8_t> p) {
    return p.size() <= 1420 && impl->input.push(Bytes(p.begin(), p.end()));
}
bool MemoryInterface::take(Bytes &b) {
    return impl->output.pop(b);
}
bool MemoryInterface::read(Bytes &b) {
    return impl->input.pop(b);
}
bool MemoryInterface::write(std::span<const std::uint8_t> p) {
    return p.size() <= 1420 && impl->output.push(Bytes(p.begin(), p.end()));
}
void MemoryInterface::close() noexcept {
    impl->input.close();
    impl->output.close();
}
bool packetAddresses(std::span<const std::uint8_t> p, Address &src, Address &dst) {
    if (p.empty())
        return false;
    if ((p[0] >> 4) == 4) {
        if (p.size() < 20 || (p[0] & 15) < 5 || std::size_t(p[0] & 15) * 4 > p.size() ||
            ((std::size_t(p[2]) << 8) | p[3]) != p.size())
            return false;
        src.v6 = dst.v6 = false;
        std::copy_n(p.begin() + 12, 4, src.bytes.begin());
        std::copy_n(p.begin() + 16, 4, dst.bytes.begin());
        return true;
    }
    if ((p[0] >> 4) == 6) {
        if (p.size() < 40 || 40 + ((std::size_t(p[4]) << 8) | p[5]) != p.size())
            return false;
        src.v6 = dst.v6 = true;
        std::copy_n(p.begin() + 8, 16, src.bytes.begin());
        std::copy_n(p.begin() + 24, 16, dst.bytes.begin());
        return true;
    }
    return false;
}
struct Node::Impl {
    std::shared_ptr<Runtime::Impl> runtime;
    Id local;
    Identity identity;
    Config config;
    std::shared_ptr<IWireTransport> transport;
    std::shared_ptr<IInterface> nic;
    std::uint64_t handle{};
    mutable std::mutex mutex;
    Stats counters;
    std::jthread worker;
    bool stopped{};
    const Peer &localPeer() const {
        auto it = std::find_if(config.peers.begin(), config.peers.end(),
                               [&](const Peer &p) { return p.id == local; });
        require(it != config.peers.end() && it->publicKey == identity.publicKey, ErrorCode::Unauthorized,
                "local participation or key not authorized");
        return *it;
    }
    void apply() {
        localPeer();
        std::vector<Id> ids;
        for (const auto &p : config.peers)
            if (p.id != local) {
                require(runtime->peer(handle, hex(p.id).c_str(), hex(p.publicKey).c_str(),
                                      p.ipv4.str().c_str(), p.ipv6.str().c_str()) == 0,
                        ErrorCode::System, "WireGuard peer configuration failed");
                ids.push_back(p.id);
            }
        transport->authorize(ids);
    }
    void run(std::stop_token stop) {
        while (!stop.stop_requested()) {
            try {
                std::lock_guard lock(mutex);
                Bytes ip;
                WirePacket packet;
                auto me = localPeer();
                for (unsigned i = 0; i < 32 && nic->read(ip); ++i) {
                    Address src, dst;
                    bool valid = ip.size() <= config.mtu && packetAddresses(ip, src, dst) &&
                                 (src == me.ipv4 || src == me.ipv6);
                    valid =
                        valid && std::any_of(config.peers.begin(), config.peers.end(), [&](const Peer &p) {
                            return p.id != local && (dst == p.ipv4 || dst == p.ipv6);
                        });
                    if (!valid) {
                        ++counters.ipRejected;
                        continue;
                    }
                    if (runtime->inject(handle, 0, nullptr, ip.data(), static_cast<int>(ip.size())) == 0)
                        ++counters.ipSent;
                    else
                        ++counters.congestion;
                }
                for (unsigned i = 0; i < 32 && transport->receive(packet); ++i) {
                    auto it = std::find_if(config.peers.begin(), config.peers.end(), [&](const Peer &p) {
                        return p.id == packet.peer && p.id != local;
                    });
                    if (it == config.peers.end()) {
                        ++counters.ipRejected;
                        continue;
                    }
                    if (runtime->inject(handle, 1, packet.peer.data(), packet.data.data(),
                                        static_cast<int>(packet.data.size())) != 0)
                        ++counters.congestion;
                }
                std::array<std::uint8_t, 2048> data{};
                Id peer{};
                for (unsigned i = 0; i < 64; ++i) {
                    int n = runtime->poll(handle, 1, peer.data(), data.data(), static_cast<int>(data.size()));
                    if (n <= 0)
                        break;
                    if (!transport->send(peer, {data.data(), static_cast<std::size_t>(n)}))
                        ++counters.congestion;
                }
                for (unsigned i = 0; i < 64; ++i) {
                    int n = runtime->poll(handle, 0, nullptr, data.data(), static_cast<int>(data.size()));
                    if (n <= 0)
                        break;
                    std::span<const std::uint8_t> p(data.data(), static_cast<std::size_t>(n));
                    Address src, dst;
                    if (!packetAddresses(p, src, dst) || (dst != me.ipv4 && dst != me.ipv6)) {
                        ++counters.ipRejected;
                        continue;
                    }
                    if (nic->write(p))
                        ++counters.ipReceived;
                    else
                        ++counters.congestion;
                }
            } catch (const std::exception &e) {
                std::lock_guard lock(mutex);
                counters.error = e.what();
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
};
Node::Node(const Runtime &r, Id local, Identity identity, Config c, std::shared_ptr<IWireTransport> t,
           std::shared_ptr<IInterface> nic)
    : impl(std::make_unique<Impl>()) {
    c.validate();
    require(t && nic, ErrorCode::Invalid, "transport and interface are required");
    impl->runtime = r.impl;
    impl->local = local;
    impl->identity = identity;
    impl->config = std::move(c);
    impl->transport = std::move(t);
    impl->nic = std::move(nic);
    impl->localPeer();
    impl->handle = r.impl->create(identity.privateKey.data(), impl->config.mtu);
    require(impl->handle != 0, ErrorCode::System, "WireGuard creation failed");
    try {
        impl->apply();
        impl->worker = std::jthread([this](std::stop_token s) { impl->run(s); });
    } catch (...) {
        r.impl->destroy(impl->handle);
        throw;
    }
}
Node::~Node() {
    stop();
}
void Node::stop() noexcept {
    if (!impl)
        return;
    impl->worker.request_stop();
    if (impl->worker.joinable())
        impl->worker.join();
    std::lock_guard lock(impl->mutex);
    impl->stopped = true;
    try {
        impl->transport->authorize({});
    } catch (...) {
    }
    if (impl->handle)
        impl->runtime->destroy(impl->handle);
    impl->handle = 0;
    impl->nic->close();
}
void Node::update(Config c) {
    c.validate();
    std::unique_lock lock(impl->mutex);
    require(!impl->stopped, ErrorCode::Closed, "VPN stopped");
    require(c.network == impl->config.network && c.revision > impl->config.revision &&
                c.mtu == impl->config.mtu && c.ipv4.str() == impl->config.ipv4.str() &&
                c.ipv6.str() == impl->config.ipv6.str(),
            ErrorCode::Conflict, "update requires same network, prefixes, MTU and newer revision");
    auto local = std::find_if(c.peers.begin(), c.peers.end(), [&](const Peer &p) {
        return p.id == impl->local && p.publicKey == impl->identity.publicKey;
    });
    if (local == c.peers.end()) {
        lock.unlock();
        stop();
        throw Error(ErrorCode::Unauthorized, "local participant revoked; VPN stopped");
    }
    const auto previousLocal = impl->localPeer();
    require(local->ipv4 == previousLocal.ipv4 && local->ipv6 == previousLocal.ipv6, ErrorCode::Conflict,
            "local address change requires a new interface");
    // Remove every old cryptographic peer and drain queues before applying a new roster.
    std::vector<Id> allowed;
    for (const auto &p : c.peers)
        if (p.id != impl->local)
            allowed.push_back(p.id);
    impl->transport->authorize(allowed);
    impl->runtime->destroy(impl->handle);
    impl->handle = 0;
    impl->config = std::move(c);
    impl->handle = impl->runtime->create(impl->identity.privateKey.data(), impl->config.mtu);
    try {
        require(impl->handle != 0, ErrorCode::System, "WireGuard recreation failed");
        impl->apply();
    } catch (...) {
        impl->stopped = true;
        impl->counters.error = "configuration failed; VPN closed";
        impl->worker.request_stop();
        if (impl->handle) {
            impl->runtime->destroy(impl->handle);
            impl->handle = 0;
        }
        impl->nic->close();
        throw;
    }
}
Stats Node::stats() const {
    std::lock_guard lock(impl->mutex);
    auto s = impl->counters;
    const auto interfaceError = impl->nic->error();
    if (!interfaceError.empty())
        s.error = interfaceError;
    s.transport = impl->transport->stats();
    if (!impl->stopped) {
        int n = impl->runtime->handshakes(impl->handle);
        s.handshakes = n > 0 ? static_cast<unsigned>(n) : 0;
    }
    return s;
}
} // namespace cypvpn
