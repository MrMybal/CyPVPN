#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <bcrypt.h>
#include "Internal.hpp"
#include "Native.hpp"
#include <algorithm>
#include <fstream>
namespace cypvpn::detail {
namespace {
struct SetupLock {
    HANDLE handle = CreateMutexW(nullptr, FALSE, L"Global\\CyPVPN-RouteConfig-v1");
    SetupLock() {
        require(handle != nullptr, ErrorCode::System, "cannot lock native VPN route setup");
        auto status = WaitForSingleObject(handle, 10000);
        require(status == WAIT_OBJECT_0 || status == WAIT_ABANDONED, ErrorCode::System,
                "native VPN route setup lock timed out");
    }
    ~SetupLock() {
        if (handle) {
            ReleaseMutex(handle);
            CloseHandle(handle);
        }
    }
};
Address addressOf(const SOCKADDR_INET &a) {
    Address p;
    p.v6 = a.si_family == AF_INET6;
    if (p.v6)
        std::memcpy(p.bytes.data(), &a.Ipv6.sin6_addr, 16);
    else
        std::memcpy(p.bytes.data(), &a.Ipv4.sin_addr, 4);
    return p;
}
SOCKADDR_INET sockaddrOf(const Address &a) {
    SOCKADDR_INET s{};
    s.si_family = a.v6 ? AF_INET6 : AF_INET;
    if (a.v6)
        std::memcpy(&s.Ipv6.sin6_addr, a.bytes.data(), 16);
    else
        std::memcpy(&s.Ipv4.sin_addr, a.bytes.data(), 4);
    return s;
}
void noConflict(const SystemRequest &r) {
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    require(GetIpForwardTable2(AF_UNSPEC, &table) == NO_ERROR, ErrorCode::System,
            "cannot inspect system routes");
    bool conflict = false;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const auto &p = table->Table[i].DestinationPrefix;
        if (p.PrefixLength == 0)
            continue;
        Prefix route{addressOf(p.Prefix), p.PrefixLength};
        if (route.overlaps(r.config.ipv4) || route.overlaps(r.config.ipv6)) {
            conflict = true;
            break;
        }
    }
    FreeMibTable(table);
    require(!conflict, ErrorCode::Conflict, "VPN prefixes overlap an existing system route");
}
struct Native : IInterface {
    HMODULE dll{};
    void *adapter{};
    void *session{};
    NET_LUID luid{};
    std::vector<MIB_IPFORWARD_ROW2> routes;
    std::vector<MIB_UNICASTIPADDRESS_ROW> addresses;
    void *(WINAPI *create)(LPCWSTR, LPCWSTR, const GUID *);
    void(WINAPI *closeAdapter)(void *);
    void(WINAPI *getLuid)(void *, NET_LUID *);
    void *(WINAPI *start)(void *, DWORD);
    void(WINAPI *end)(void *);
    BYTE *(WINAPI *receive)(void *, DWORD *);
    void(WINAPI *release)(void *, BYTE *);
    BYTE *(WINAPI *allocate)(void *, DWORD);
    void(WINAPI *send)(void *, BYTE *);
    ~Native() override {
        close();
        if (dll)
            FreeLibrary(dll);
    }
    void close() noexcept override {
        if (session) {
            end(session);
            session = nullptr;
        }
        for (const auto &r : routes)
            DeleteIpForwardEntry2(&r);
        routes.clear();
        for (const auto &a : addresses)
            DeleteUnicastIpAddressEntry(&a);
        addresses.clear();
        if (adapter) {
            closeAdapter(adapter);
            adapter = nullptr;
        }
    }
    bool read(Bytes &b) override {
        DWORD n = 0;
        auto p = receive(session, &n);
        if (!p) {
            require(GetLastError() == ERROR_NO_MORE_ITEMS, ErrorCode::System, "Wintun receive failed");
            return false;
        }
        if (n <= 1420)
            b.assign(p, p + n);
        release(session, p);
        return n <= 1420;
    }
    bool write(std::span<const std::uint8_t> b) override {
        auto p = allocate(session, static_cast<DWORD>(b.size()));
        if (!p)
            return false;
        std::copy(b.begin(), b.end(), p);
        send(session, p);
        return true;
    }
};
void verifyDriver(const std::filesystem::path &p) {
    std::ifstream in(p, std::ios::binary);
    require(bool(in), ErrorCode::System, "official wintun.dll missing");
    Bytes data((std::istreambuf_iterator<char>(in)), {});
    require(data.size() < 2 * 1024 * 1024, ErrorCode::Invalid, "Wintun DLL size refused");
    BCRYPT_ALG_HANDLE alg{};
    require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, ErrorCode::System,
            "SHA256 unavailable");
    Key hash{};
    auto status = BCryptHash(alg, nullptr, 0, data.data(), static_cast<ULONG>(data.size()), hash.data(), 32);
    BCryptCloseAlgorithmProvider(alg, 0);
    require(status == 0 && hex(hash) == "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
            ErrorCode::Unauthorized, "Wintun must be the official signed 0.14.1 amd64 DLL");
}
} // namespace
std::unique_ptr<IInterface> createNative(const SystemRequest &r, const std::filesystem::path &driver) {
    r.validate();
    SetupLock setupLock;
    noConflict(r);
    require(driver.is_absolute(), ErrorCode::Invalid, "absolute driver path required");
    verifyDriver(driver);
    auto name = "cp" + hex(r.config.network).substr(0, 12);
    std::wstring wide(name.begin(), name.end());
    NET_LUID existing{};
    require(ConvertInterfaceAliasToLuid(wide.c_str(), &existing) != NO_ERROR, ErrorCode::Conflict,
            "CyPVPN interface name already exists; refusing adoption");
    auto n = std::make_unique<Native>();
    n->dll = LoadLibraryExW(driver.c_str(), nullptr,
                            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    require(n->dll != nullptr, ErrorCode::System, "Wintun load failed");
#define LOAD(field, name)                                                                                    \
    n->field = reinterpret_cast<decltype(n->field)>(GetProcAddress(n->dll, name));                           \
    require(n->field != nullptr, ErrorCode::System, "missing Wintun export " name)
    LOAD(create, "WintunCreateAdapter");
    LOAD(closeAdapter, "WintunCloseAdapter");
    LOAD(getLuid, "WintunGetAdapterLUID");
    LOAD(start, "WintunStartSession");
    LOAD(end, "WintunEndSession");
    LOAD(receive, "WintunReceivePacket");
    LOAD(release, "WintunReleaseReceivePacket");
    LOAD(allocate, "WintunAllocateSendPacket");
    LOAD(send, "WintunSendPacket");
#undef LOAD
    n->adapter = n->create(wide.c_str(), L"CyPVPN", nullptr);
    require(n->adapter != nullptr, ErrorCode::System, "Wintun creation requires elevated helper privileges");
    n->getLuid(n->adapter, &n->luid);
    for (const auto &a : {r.local.ipv4, r.local.ipv6}) {
        MIB_IPINTERFACE_ROW iface{};
        InitializeIpInterfaceEntry(&iface);
        iface.Family = a.v6 ? AF_INET6 : AF_INET;
        iface.InterfaceLuid = n->luid;
        require(GetIpInterfaceEntry(&iface) == NO_ERROR, ErrorCode::System, "IP interface query failed");
        iface.NlMtu = r.config.mtu;
        iface.ForwardingEnabled = FALSE;
        iface.WeakHostSend = FALSE;
        iface.WeakHostReceive = FALSE;
        iface.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        iface.UseAutomaticMetric = FALSE;
        iface.Metric = 5;
        iface.DadTransmits = 0;
        iface.SitePrefixLength = 0;
        require(SetIpInterfaceEntry(&iface) == NO_ERROR, ErrorCode::System, "IP interface setup failed");
        MIB_UNICASTIPADDRESS_ROW address{};
        InitializeUnicastIpAddressEntry(&address);
        address.InterfaceLuid = n->luid;
        address.Address = sockaddrOf(a);
        address.OnLinkPrefixLength = a.v6 ? 128 : 32;
        address.PrefixOrigin = IpPrefixOriginManual;
        address.SuffixOrigin = IpSuffixOriginManual;
        address.DadState = IpDadStatePreferred;
        require(CreateUnicastIpAddressEntry(&address) == NO_ERROR, ErrorCode::System,
                "VPN address creation failed");
        n->addresses.push_back(address);
    }
    for (const auto &p : {r.config.ipv4, r.config.ipv6}) {
        MIB_IPFORWARD_ROW2 route{};
        InitializeIpForwardEntry(&route);
        route.InterfaceLuid = n->luid;
        route.DestinationPrefix.Prefix = sockaddrOf(p.address);
        route.DestinationPrefix.PrefixLength = static_cast<UINT8>(p.bits);
        route.NextHop.si_family = p.address.v6 ? AF_INET6 : AF_INET;
        route.Protocol = static_cast<NL_ROUTE_PROTOCOL>(MIB_IPPROTO_NETMGMT);
        route.Metric = 5;
        require(CreateIpForwardEntry2(&route) == NO_ERROR, ErrorCode::System, "VPN route creation failed");
        n->routes.push_back(route);
    }
    n->session = n->start(n->adapter, 0x20000);
    require(n->session != nullptr, ErrorCode::System, "Wintun session creation failed");
    return n;
}
} // namespace cypvpn::detail
