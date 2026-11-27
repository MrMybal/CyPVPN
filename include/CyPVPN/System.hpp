// SPDX-License-Identifier: MIT
#pragma once
#include <CyPVPN/CyPVPN.hpp>
namespace cypvpn {
struct SystemRequest {
    Config config;
    Peer local;
    /// Actual CyLink transport IP destinations supplied by the host. Prefix overlap is refused.
    /// CyTransport's current metrics API does not expose socket addresses.
    std::vector<Address> transportEndpoints;
    void validate() const;
};
/// Connects to the separately elevated cypvpn_helper, with mutual PID authentication.
/// Windows: local named pipe with same-user DACL; Linux: Unix socket, SO_PEERCRED.
/// The helper creates an ephemeral TUN, host addresses and only the two VPN routes.
/// No global DNS/default route/NAT/forwarding is configured.
class SystemInterface final : public IInterface {
  public:
    static std::shared_ptr<SystemInterface> connect(const std::string &endpoint, std::uint32_t helperPid,
                                                    const SystemRequest &);
    ~SystemInterface() override;
    bool read(Bytes &) override;
    bool write(std::span<const std::uint8_t>) override;
    void close() noexcept override;
    std::string error() const override;

  private:
    SystemInterface();
    struct Impl;
    std::unique_ptr<Impl> impl;
};
} // namespace cypvpn
