#include "Ipc.hpp"
namespace cypvpn {
void SystemRequest::validate() const {
    auto c = config;
    auto p = local;
    p.id = {1};
    p.publicKey = {1};
    c.peers = {p};
    c.validate();
    require(transportEndpoints.size() <= 64, ErrorCode::Invalid, "endpoint budget exceeded");
    for (const auto &a : transportEndpoints)
        require(!c.ipv4.contains(a) && !c.ipv6.contains(a), ErrorCode::Conflict,
                "VPN prefix would capture transport traffic");
}
struct SystemInterface::Impl {
    detail::Channel channel;
    Queue<Bytes> input, output;
    std::jthread worker;
    mutable std::mutex mutex;
    std::string error;
    std::atomic<bool> closed{};
    void run(std::stop_token stop) {
        try {
            while (!stop.stop_requested()) {
                Bytes b;
                for (unsigned i = 0; i < 32 && channel.read(b); ++i) {
                    if (b[0] == 4)
                        throw Error(ErrorCode::System, std::string(b.begin() + 1, b.end()));
                    require(b[0] == 2 && b.size() <= 1421, ErrorCode::Invalid, "unexpected helper frame");
                    if (!input.push(Bytes(b.begin() + 1, b.end())))
                        throw Error(ErrorCode::Congested, "system input queue full");
                }
                for (unsigned i = 0; i < 32 && output.pop(b); ++i) {
                    b.insert(b.begin(), 2);
                    channel.write(b);
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        } catch (const std::exception &e) {
            std::lock_guard lock(mutex);
            error = e.what();
        }
        closed = true;
        channel.close();
    }
};
SystemInterface::SystemInterface() : impl(std::make_unique<Impl>()) {}
std::shared_ptr<SystemInterface>
SystemInterface::connect(const std::string &endpoint, std::uint32_t helperPid, const SystemRequest &request) {
    request.validate();
    require(helperPid > 0, ErrorCode::Invalid, "helper PID required");
    auto v = std::shared_ptr<SystemInterface>(new SystemInterface());
    auto &channel = v->impl->channel;
#ifdef _WIN32
    require(endpoint.starts_with("\\\\.\\pipe\\CyPVPN-") && endpoint.size() < 200, ErrorCode::Invalid,
            "invalid local pipe name");
    auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (channel.handle == INVALID_HANDLE_VALUE) {
        channel.handle = CreateFileA(endpoint.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                     OPEN_EXISTING, 0, nullptr);
        if (channel.handle != INVALID_HANDLE_VALUE)
            break;
        require(std::chrono::steady_clock::now() < until, ErrorCode::System, "helper pipe not available");
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ULONG pid = 0;
    require(GetNamedPipeServerProcessId(channel.handle, &pid) && pid == helperPid, ErrorCode::Unauthorized,
            "helper PID mismatch");
    DWORD mode = PIPE_READMODE_BYTE | PIPE_NOWAIT;
    require(SetNamedPipeHandleState(channel.handle, &mode, nullptr, nullptr) != 0, ErrorCode::System,
            "cannot configure helper pipe");
#else
    require(!endpoint.empty() && endpoint.front() == '/' && endpoint.size() < sizeof(sockaddr_un::sun_path),
            ErrorCode::Invalid, "invalid helper socket path");
    channel.handle = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    require(channel.handle >= 0, ErrorCode::System, "socket creation failed");
    sockaddr_un a{};
    a.sun_family = AF_UNIX;
    std::copy(endpoint.begin(), endpoint.end(), a.sun_path);
    auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (::connect(channel.handle, reinterpret_cast<sockaddr *>(&a), sizeof(a)) != 0) {
        require((errno == ENOENT || errno == ECONNREFUSED) && std::chrono::steady_clock::now() < until,
                ErrorCode::System, "helper socket unavailable");
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ucred credentials{};
    socklen_t n = sizeof(credentials);
    require(getsockopt(channel.handle, SOL_SOCKET, SO_PEERCRED, &credentials, &n) == 0 &&
                credentials.uid == 0 && credentials.pid == static_cast<pid_t>(helperPid),
            ErrorCode::Unauthorized, "helper credentials mismatch");
#endif
    channel.write(detail::encode(request));
    Bytes response;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!channel.read(response)) {
        require(std::chrono::steady_clock::now() < deadline, ErrorCode::System, "helper setup timed out");
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    require(response.size() == 1 && response[0] == 3, ErrorCode::System,
            response.size() > 1 ? std::string(response.begin() + 1, response.end()) : "helper setup failed");
    v->impl->worker = std::jthread([p = v->impl.get()](std::stop_token s) { p->run(s); });
    return v;
}
SystemInterface::~SystemInterface() {
    close();
}
bool SystemInterface::read(Bytes &b) {
    return impl->input.pop(b);
}
bool SystemInterface::write(std::span<const std::uint8_t> p) {
    return !impl->closed && p.size() <= 1420 && impl->output.push(Bytes(p.begin(), p.end()));
}
void SystemInterface::close() noexcept {
    impl->closed = true;
    impl->worker.request_stop();
    if (impl->worker.joinable())
        impl->worker.join();
    impl->channel.close();
    impl->input.close();
    impl->output.close();
}
std::string SystemInterface::error() const {
    std::lock_guard lock(impl->mutex);
    return impl->error;
}
} // namespace cypvpn
