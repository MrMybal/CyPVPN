#include "Internal.hpp"
#include <CyPVPN/Transport.hpp>
#include <algorithm>
#include <atomic>
#include <map>
#include <set>
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <sys/random.h>
#endif
namespace cypvpn {
namespace {
constexpr std::size_t header = 24, maxWire = 2048;
std::uint64_t read64(std::span<const std::uint8_t> b, std::size_t n) {
    std::uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i)
        v = (v << 8) | b[n + i];
    return v;
}
void put64(Bytes &b, std::uint64_t n) {
    for (int i = 7; i >= 0; --i)
        b.push_back(static_cast<std::uint8_t>(n >> (i * 8)));
}
std::uint64_t random64() {
    std::uint64_t n{};
#ifdef _WIN32
    require(BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&n), sizeof(n),
                            BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0,
            ErrorCode::System, "transport random failed");
#else
    require(getrandom(&n, sizeof(n), 0) == sizeof(n), ErrorCode::System, "transport random failed");
#endif
    return n;
}
Id idOf(const cytransport::PeerId &p) {
    Id id;
    std::copy(p.bytes().begin(), p.bytes().end(), id.begin());
    return id;
}
} // namespace
struct TransportAdapter::Impl {
    struct Frame {
        Id peer;
        Bytes data;
    };
    struct Assembly {
        Bytes data;
        std::vector<bool> mask;
        std::size_t used{};
        unsigned fragments{};
        std::chrono::steady_clock::time_point created;
    };
    mutable std::mutex mutex;
    std::map<Id, std::shared_ptr<cytransport::IPeerSession>> sessions;
    std::set<Id> allowed;
    std::map<Id, std::map<std::pair<std::uint64_t, std::uint64_t>, Assembly>> assemblies;
    // Completed ids are retained in a bounded replay window. WireGuard also checks data replay.
    std::map<Id, std::deque<std::pair<std::uint64_t, std::uint64_t>>> completed;
    Queue<Frame> incoming;
    std::atomic<std::uint64_t> sent{}, received{}, dropped{}, malformed{}, expired{};
    std::uint64_t incarnation = random64(), sequence{};
    void expire() {
        auto now = std::chrono::steady_clock::now();
        for (auto &[peer, map] : assemblies) {
            (void)peer;
            for (auto i = map.begin(); i != map.end();)
                if (now - i->second.created > std::chrono::seconds(2)) {
                    i = map.erase(i);
                    ++expired;
                } else
                    ++i;
        }
    }
};
TransportAdapter::TransportAdapter() : impl(std::make_shared<Impl>()) {}
TransportAdapter::~TransportAdapter() {
    std::map<Id, std::shared_ptr<cytransport::IPeerSession>> sessions;
    {
        std::lock_guard lock(impl->mutex);
        sessions.swap(impl->sessions);
        impl->allowed.clear();
    }
    for (auto &[id, s] : sessions) {
        (void)id;
        s->setDatagramHandler(datagramChannel, {});
    }
    impl->incoming.close();
}
void TransportAdapter::attach(std::shared_ptr<cytransport::IPeerSession> s) {
    require(s && s->isConnected(), ErrorCode::Closed, "session disconnected");
    require(s->maxDatagramSize() >= 88, ErrorCode::Unsupported,
            "VPN requires datagrams with at least 88 bytes");
    auto id = idOf(s->remotePeerId());
    std::shared_ptr<cytransport::IPeerSession> old;
    {
        std::lock_guard lock(impl->mutex);
        require(impl->allowed.contains(id), ErrorCode::Unauthorized, "peer not authorized for VPN");
        old = impl->sessions[id];
        impl->sessions[id] = s;
        impl->assemblies.erase(id);
        impl->completed.erase(id);
    }
    if (old && old != s)
        old->setDatagramHandler(datagramChannel, {});
    std::weak_ptr<Impl> weak = impl;
    s->setDatagramHandler(
        datagramChannel, [weak, id](std::uint8_t, std::span<const std::uint8_t> p) noexcept {
            if (auto v = weak.lock()) {
                try {
                    if (p.size() < header || p.size() > maxWire) {
                        ++v->malformed;
                        return;
                    }
                    std::unique_lock lock(v->incoming.mutex, std::try_to_lock);
                    if (!lock.owns_lock() || v->incoming.closed || v->incoming.data.size() >= 256) {
                        ++v->dropped;
                        return;
                    }
                    v->incoming.data.push_back({id, Bytes(p.begin(), p.end())});
                } catch (...) {
                    ++v->dropped;
                }
            }
        });
}
void TransportAdapter::detach(const Id &id) {
    std::shared_ptr<cytransport::IPeerSession> s;
    {
        std::lock_guard lock(impl->mutex);
        if (auto it = impl->sessions.find(id); it != impl->sessions.end()) {
            s = it->second;
            impl->sessions.erase(it);
        }
        impl->assemblies.erase(id);
        impl->completed.erase(id);
    }
    if (s)
        s->setDatagramHandler(datagramChannel, {});
}
void TransportAdapter::authorize(std::span<const Id> ids) {
    require(ids.size() <= 64, ErrorCode::Invalid, "transport peer budget exceeded");
    std::vector<Id> remove;
    {
        std::lock_guard lock(impl->mutex);
        impl->allowed = {ids.begin(), ids.end()};
        for (const auto &[id, s] : impl->sessions) {
            (void)s;
            if (!impl->allowed.contains(id))
                remove.push_back(id);
        }
        impl->assemblies.clear();
        impl->completed.clear();
        {
            std::lock_guard qlock(impl->incoming.mutex);
            impl->incoming.data.clear();
        }
    }
    for (const auto &id : remove)
        detach(id);
}
bool TransportAdapter::send(const Id &id, std::span<const std::uint8_t> p) {
    std::shared_ptr<cytransport::IPeerSession> s;
    std::uint64_t sequence;
    {
        std::lock_guard lock(impl->mutex);
        auto it = impl->sessions.find(id);
        if (!impl->allowed.contains(id) || it == impl->sessions.end()) {
            ++impl->dropped;
            return false;
        }
        s = it->second;
        sequence = ++impl->sequence;
    }
    auto mtu = s->maxDatagramSize();
    if (mtu < 88 || p.empty() || p.size() > maxWire) {
        ++impl->malformed;
        return false;
    }
    auto capacity = std::min(mtu, maxWire) - header;
    auto count = (p.size() + capacity - 1) / capacity;
    if (count > 32) {
        ++impl->malformed;
        return false;
    }
    for (std::size_t off = 0; off < p.size(); off += capacity) {
        auto n = std::min(capacity, p.size() - off);
        Bytes b{'C', 'P', 'V', 1};
        put64(b, impl->incarnation);
        put64(b, sequence);
        b.push_back(static_cast<std::uint8_t>(p.size() >> 8));
        b.push_back(static_cast<std::uint8_t>(p.size()));
        b.push_back(static_cast<std::uint8_t>(off >> 8));
        b.push_back(static_cast<std::uint8_t>(off));
        b.insert(b.end(), p.begin() + static_cast<std::ptrdiff_t>(off),
                 p.begin() + static_cast<std::ptrdiff_t>(off + n));
        if (!s->sendDatagram(datagramChannel, b)) {
            ++impl->dropped;
            return false;
        }
        ++impl->sent;
    }
    return true;
}
bool TransportAdapter::receive(WirePacket &packet) {
    std::lock_guard lock(impl->mutex);
    impl->expire();
    Impl::Frame frame;
    for (unsigned budget = 0; budget < 256 && impl->incoming.pop(frame); ++budget) {
        auto p = std::span<const std::uint8_t>(frame.data);
        if (!impl->allowed.contains(frame.peer) || p.size() <= header || p[0] != 'C' || p[1] != 'P' ||
            p[2] != 'V' || p[3] != 1) {
            ++impl->malformed;
            continue;
        }
        auto total = (std::size_t(p[20]) << 8) | p[21], offset = (std::size_t(p[22]) << 8) | p[23],
             n = p.size() - header;
        if (total == 0 || total > maxWire || offset >= total || n > total - offset) {
            ++impl->malformed;
            continue;
        }
        auto key = std::pair{read64(p, 4), read64(p, 12)};
        auto &completed = impl->completed[frame.peer];
        if (std::find(completed.begin(), completed.end(), key) != completed.end()) {
            ++impl->dropped;
            continue;
        }
        auto &map = impl->assemblies[frame.peer];
        auto it = map.find(key);
        if (it == map.end()) {
            if (map.size() >= 16) {
                ++impl->dropped;
                continue;
            }
            it = map.emplace(key, Impl::Assembly{Bytes(total), std::vector<bool>(total), 0, 0,
                                                 std::chrono::steady_clock::now()})
                     .first;
        }
        auto &a = it->second;
        if (a.data.size() != total) {
            map.erase(it);
            ++impl->malformed;
            continue;
        }
        bool duplicate = true, conflict = false;
        for (std::size_t i = 0; i < n; ++i) {
            if (!a.mask[offset + i])
                duplicate = false;
            else if (a.data[offset + i] != p[header + i])
                conflict = true;
        }
        if (conflict || (!duplicate && ++a.fragments > 32)) {
            map.erase(it);
            ++impl->malformed;
            continue;
        }
        if (duplicate) {
            ++impl->dropped;
            continue;
        }
        for (std::size_t i = 0; i < n; ++i) {
            if (!a.mask[offset + i]) {
                a.mask[offset + i] = true;
                ++a.used;
                a.data[offset + i] = p[header + i];
            }
        }
        if (a.used == total) {
            packet = {frame.peer, std::move(a.data)};
            map.erase(it);
            completed.push_back(key);
            if (completed.size() > 256)
                completed.pop_front();
            ++impl->received;
            return true;
        }
    }
    return false;
}
TransportStats TransportAdapter::stats() const {
    return {impl->sent.load(), impl->received.load(), impl->dropped.load(), impl->malformed.load(),
            impl->expired.load()};
}
} // namespace cypvpn
