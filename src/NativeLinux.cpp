#include "Internal.hpp"
#include "Native.hpp"
#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <linux/if_tun.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
namespace cypvpn::detail {
namespace {
struct SetupLock {
    int fd = open("/run/lock/cypvpn-network.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    SetupLock() {
        struct stat st {};
        require(fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
                    (st.st_mode & 077) == 0 && flock(fd, LOCK_EX) == 0,
                ErrorCode::System, "cannot lock native VPN route setup");
    }
    ~SetupLock() {
        if (fd >= 0)
            ::close(fd);
    }
};
struct Netlink {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    unsigned sequence{};
    Netlink() {
        require(fd >= 0, ErrorCode::System, "netlink unavailable");
        timeval timeout{2, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    }
    ~Netlink() {
        if (fd >= 0)
            ::close(fd);
    }
    void send(nlmsghdr *h) {
        h->nlmsg_seq = ++sequence;
        sockaddr_nl a{};
        a.nl_family = AF_NETLINK;
        require(sendto(fd, h, h->nlmsg_len, 0, reinterpret_cast<sockaddr *>(&a), sizeof(a)) ==
                    static_cast<ssize_t>(h->nlmsg_len),
                ErrorCode::System, "netlink send failed");
    }
    void ack() {
        char data[8192];
        auto size = recv(fd, data, sizeof(data), 0);
        require(size > 0, ErrorCode::System, "netlink acknowledgement missing");
        for (auto *h = reinterpret_cast<nlmsghdr *>(data); NLMSG_OK(h, size); h = NLMSG_NEXT(h, size))
            if (h->nlmsg_type == NLMSG_ERROR) {
                auto *e = static_cast<nlmsgerr *>(NLMSG_DATA(h));
                require(e->error == 0, ErrorCode::System,
                        "netlink operation failed: " + std::to_string(e->error));
                return;
            }
        throw Error(ErrorCode::System, "netlink acknowledgement invalid");
    }
};
void attr(nlmsghdr *h, unsigned type, const void *data, std::size_t n) {
    auto *a = reinterpret_cast<rtattr *>(reinterpret_cast<char *>(h) + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = static_cast<unsigned short>(type);
    a->rta_len = static_cast<unsigned short>(RTA_LENGTH(n));
    std::memcpy(RTA_DATA(a), data, n);
    h->nlmsg_len = static_cast<unsigned>(NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len));
}
void noConflict(const SystemRequest &r) {
    Netlink nl;
    struct {
        nlmsghdr h;
        rtmsg m;
    } q{};
    q.h.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
    q.h.nlmsg_type = RTM_GETROUTE;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    q.m.rtm_family = AF_UNSPEC;
    nl.send(&q.h);
    bool done = false;
    while (!done) {
        char data[32768];
        auto size = recv(nl.fd, data, sizeof(data), 0);
        require(size > 0, ErrorCode::System, "cannot inspect system route table");
        for (auto *h = reinterpret_cast<nlmsghdr *>(data); NLMSG_OK(h, size); h = NLMSG_NEXT(h, size)) {
            if (h->nlmsg_type == NLMSG_DONE) {
                done = true;
                break;
            }
            require(h->nlmsg_type != NLMSG_ERROR, ErrorCode::System, "route enumeration failed");
            if (h->nlmsg_type != RTM_NEWROUTE)
                continue;
            auto *m = static_cast<rtmsg *>(NLMSG_DATA(h));
            if ((m->rtm_family != AF_INET && m->rtm_family != AF_INET6) || m->rtm_dst_len == 0)
                continue;
            Prefix p;
            p.address.v6 = m->rtm_family == AF_INET6;
            p.bits = m->rtm_dst_len;
            int len = static_cast<int>(RTM_PAYLOAD(h));
            for (auto *a = RTM_RTA(m); RTA_OK(a, len); a = RTA_NEXT(a, len))
                if (a->rta_type == RTA_DST && RTA_PAYLOAD(a) >= (p.address.v6 ? 16 : 4))
                    std::memcpy(p.address.bytes.data(), RTA_DATA(a), p.address.v6 ? 16 : 4);
            require(!p.overlaps(r.config.ipv4) && !p.overlaps(r.config.ipv6), ErrorCode::Conflict,
                    "VPN prefix overlaps an existing route");
        }
    }
}
struct Native : IInterface {
    int fd = -1;
    ~Native() override {
        close();
    }
    void close() noexcept override {
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }
    bool read(Bytes &b) override {
        b.resize(1420);
        auto n = ::read(fd, b.data(), b.size());
        if (n < 0) {
            require(errno == EAGAIN || errno == EWOULDBLOCK, ErrorCode::System, "TUN read failed");
            return false;
        }
        b.resize(static_cast<std::size_t>(n));
        return n > 0;
    }
    bool write(std::span<const std::uint8_t> b) override {
        return ::write(fd, b.data(), b.size()) == static_cast<ssize_t>(b.size());
    }
};
void address(unsigned index, const Address &a) {
    Netlink nl;
    struct {
        nlmsghdr h;
        ifaddrmsg m;
        char attrs[128];
    } q{};
    q.h.nlmsg_len = NLMSG_LENGTH(sizeof(ifaddrmsg));
    q.h.nlmsg_type = RTM_NEWADDR;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    q.m.ifa_family = a.v6 ? AF_INET6 : AF_INET;
    q.m.ifa_prefixlen = a.v6 ? 128 : 32;
    q.m.ifa_index = index;
    q.m.ifa_flags = IFA_F_NODAD;
    attr(&q.h, IFA_LOCAL, a.bytes.data(), a.v6 ? 16 : 4);
    attr(&q.h, IFA_ADDRESS, a.bytes.data(), a.v6 ? 16 : 4);
    nl.send(&q.h);
    nl.ack();
}
void route(unsigned index, const Prefix &p) {
    Netlink nl;
    struct {
        nlmsghdr h;
        rtmsg m;
        char attrs[128];
    } q{};
    q.h.nlmsg_len = NLMSG_LENGTH(sizeof(rtmsg));
    q.h.nlmsg_type = RTM_NEWROUTE;
    q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    q.m.rtm_family = p.address.v6 ? AF_INET6 : AF_INET;
    q.m.rtm_dst_len = static_cast<unsigned char>(p.bits);
    q.m.rtm_table = RT_TABLE_MAIN;
    q.m.rtm_protocol = RTPROT_STATIC;
    q.m.rtm_scope = RT_SCOPE_LINK;
    q.m.rtm_type = RTN_UNICAST;
    attr(&q.h, RTA_DST, p.address.bytes.data(), p.address.v6 ? 16 : 4);
    attr(&q.h, RTA_OIF, &index, sizeof(index));
    nl.send(&q.h);
    nl.ack();
}
} // namespace
std::unique_ptr<IInterface> createNative(const SystemRequest &r, const std::filesystem::path &) {
    r.validate();
    SetupLock setupLock;
    noConflict(r);
    auto name = "cp" + hex(r.config.network).substr(0, 12);
    require(if_nametoindex(name.c_str()) == 0, ErrorCode::Conflict,
            "interface already exists; refusing adoption");
    auto n = std::make_unique<Native>();
    n->fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    require(n->fd >= 0, ErrorCode::System, "TUN device unavailable");
    ifreq req{};
    std::copy(name.begin(), name.end(), req.ifr_name);
    req.ifr_flags = IFF_TUN | IFF_NO_PI;
    require(ioctl(n->fd, TUNSETIFF, &req) == 0, ErrorCode::System, "TUN creation requires CAP_NET_ADMIN");
    auto index = if_nametoindex(name.c_str());
    int control = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    require(control >= 0, ErrorCode::System, "interface control unavailable");
    req.ifr_mtu = r.config.mtu;
    bool ok = ioctl(control, SIOCSIFMTU, &req) == 0;
    req.ifr_flags = IFF_UP | IFF_RUNNING;
    ok = ok && ioctl(control, SIOCSIFFLAGS, &req) == 0;
    ::close(control);
    require(ok, ErrorCode::System, "TUN setup failed");
    for (const auto &file : {"/proc/sys/net/ipv4/conf/" + name + "/forwarding",
                             "/proc/sys/net/ipv6/conf/" + name + "/forwarding",
                             "/proc/sys/net/ipv6/conf/" + name + "/accept_ra"}) {
        std::ofstream out(file);
        out << "0\n";
        require(bool(out), ErrorCode::System, "cannot disable per-interface forwarding/RA");
    }
    address(index, r.local.ipv4);
    address(index, r.local.ipv6);
    route(index, r.config.ipv4);
    route(index, r.config.ipv6);
    return n;
}
} // namespace cypvpn::detail
