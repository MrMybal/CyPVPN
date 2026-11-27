// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

/// Headless layer-3 VPN. No CyLink dependency in this header or in CyPVPN::Core.
namespace cypvpn {
inline constexpr auto version = "0.1.0";
using Bytes = std::vector<std::uint8_t>;
using Id = std::array<std::uint8_t, 32>;
using Key = Id;
enum class ErrorCode { Invalid, Unauthorized, Conflict, Unsupported, Congested, System, Closed };
class Error : public std::runtime_error {
  public:
    ErrorCode code;
    Error(ErrorCode c, const std::string &s) : std::runtime_error(s), code(c) {}
};
std::string hex(const Id &);
Id unhex(const std::string &);

/// Loads only the explicit bridge path, checks ABI 1. Must outlive all Nodes and identities.
class Runtime {
  public:
    explicit Runtime(const std::filesystem::path &bridge);
    ~Runtime();
    Runtime(const Runtime &) = delete;
    Runtime &operator=(const Runtime &) = delete;
    struct Impl;
    std::shared_ptr<Impl> impl;
};
/// Private keys are random, one per Network and node. Never serialize this object into announcements.
struct Identity {
    Key privateKey{}, publicKey{};
    static Identity generate(const Runtime &);
    /// Atomic exclusive creation; rejects symlinks, wrong owner and permissive key files.
    static Identity loadOrCreate(const Runtime &, const std::filesystem::path &keyFile);
    ~Identity();
};
struct Address {
    std::array<std::uint8_t, 16> bytes{};
    bool v6{};
    static Address parse(const std::string &);
    std::string str() const;
    friend bool operator==(const Address &, const Address &) = default;
    friend auto operator<=>(const Address &, const Address &) = default;
};
struct Prefix {
    Address address;
    unsigned bits{};
    static Prefix parse(const std::string &);
    bool contains(const Address &) const;
    bool overlaps(const Prefix &) const;
    std::string str() const;
};
struct Peer {
    Id id{};
    Key publicKey{};
    Address ipv4, ipv6;
    friend bool operator==(const Peer &, const Peer &) = default;
};
/// Trusted configuration, installed by an application's authenticated admin control plane.
/// Exact host AllowedIPs enforce source ownership. Member announcements cannot change this roster.
struct Config {
    Id network{};
    std::uint64_t revision{1};
    Prefix ipv4 = Prefix::parse("10.77.0.0/24"), ipv6 = Prefix::parse("fd77::/64");
    std::uint16_t mtu{1280};
    std::vector<Peer> peers;
    void validate() const;
};
/// Persistent collision-checked allocator. Retired leases remain reserved across restarts.
/// One administrator process owns the ledger (exclusive OS file lock for its lifetime).
class AddressPool {
  public:
    AddressPool(std::filesystem::path ledger, Prefix ipv4, Prefix ipv6);
    ~AddressPool();
    Peer allocate(const Id &, const Key &);
    void rotateKey(const Id &, const Key &); // Explicit administrative action; no implicit key replacement.
    struct Impl;

  private:
    std::unique_ptr<Impl> impl;
};
struct WirePacket {
    Id peer;
    Bytes data;
};
struct TransportStats {
    std::uint64_t sent{}, received{}, dropped{}, malformed{}, expired{};
};
/// One Network only. Implementations must authenticate peer ids before delivering packets.
class IWireTransport {
  public:
    virtual ~IWireTransport() = default;
    virtual void authorize(std::span<const Id>) = 0;
    virtual bool send(const Id &, std::span<const std::uint8_t>) = 0;
    virtual bool receive(WirePacket &) = 0;
    virtual TransportStats stats() const = 0;
};
/// OS interfaces and unprivileged memory tests share this packet contract.
class IInterface {
  public:
    virtual ~IInterface() = default;
    virtual bool read(Bytes &) = 0;
    virtual bool write(std::span<const std::uint8_t>) = 0;
    virtual std::string error() const {
        return {};
    }
    virtual void close() noexcept = 0;
};
class MemoryInterface final : public IInterface {
  public:
    MemoryInterface();
    ~MemoryInterface() override;
    bool inject(std::span<const std::uint8_t>); // Application -> WireGuard
    bool take(Bytes &);                         // WireGuard -> application
    bool read(Bytes &) override;
    bool write(std::span<const std::uint8_t>) override;
    void close() noexcept override;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};
struct Stats {
    std::uint64_t ipSent{}, ipReceived{}, ipRejected{}, congestion{};
    unsigned handshakes{};
    TransportStats transport;
    std::string error;
};
/// One active VPN. Configuration updates and stop are application-thread operations.
/// A worker owns WireGuard interaction; transport callbacks never call Go or OS operations.
/// Serialize update/stop/destruction on the application thread. stats() is thread-safe.
class Node {
  public:
    Node(const Runtime &, Id local, Identity identity, Config, std::shared_ptr<IWireTransport>,
         std::shared_ptr<IInterface>);
    ~Node();
    Node(const Node &) = delete;
    Node &operator=(const Node &) = delete;
    void update(Config);  // Same Network, increasing revision. Fail closed on apply error.
    void stop() noexcept; // Idempotent, joins worker and destroys WireGuard state.
    Stats stats() const;

  private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};
} // namespace cypvpn
