// Definitions the nekobox GUI executable provides in main.cpp / HTTPRequestHelper.cpp, which
// the harnesses cannot link (both pull in the Qt Widgets main window and its .ui headers).
//
//  - The globals below are copied from src/gharqad/main.cpp (same names, same values).
//  - Configs::databaseManager: main() installs a FileDatabaseManager that writes the profile
//    store under the app's config dir. Beans save themselves when the last reference goes away
//    (AbstractBean::~AbstractBean), so a store is required. The harnesses use an in-memory one
//    that serializes the record the way the file store does (JsonStore::content) and keeps
//    nothing, so no input can affect a later one and nothing is written to disk.
//  - The three network entry points are only called by GroupUpdater::Update/AsyncUpdateGroup
//    (fetching a subscription URL), which no harness calls; they abort if ever reached so a
//    path we did not expect to take is loud, not silently faked.
#include <cstdlib>
#include <memory>

#include <QMap>
#include <QObject>
#include <QString>
#include <QVariantMap>

#include <nekobox/dataStore/Database.hpp>
#include <nekobox/dataStore/DatabaseRocksDB.hpp>
#include <nekobox/dataStore/ResourceEntity.hpp>
#include <nekobox/dataStore/HTTPRequestHelper.hpp>

QVariantMap ruleSetMap;

namespace Stats {
std::unique_ptr<DatabaseLogger> databaseLogger = std::make_unique<DatabaseLogger>();
}

namespace {
class NoPersistDatabaseManager : public Configs::DatabaseManager {
public:
    bool Save(JsonStore *store) override {
        (void) store->content(true);
        return false;
    }
    bool Load(JsonStore *) override { return false; }
    bool Drop(char, int) override { return false; }
    QList<int> Query(char) override { return {}; }
};
}  // namespace

namespace Configs {
std::shared_ptr<DatabaseManager> databaseManager = std::make_shared<NoPersistDatabaseManager>();
class ResourceManager *resourceManager;
}  // namespace Configs

namespace Preset {
namespace SingBox {
// Filled in main() of src/gharqad/main.cpp; same table.
QMap<QString, QString> OutboundTypes = {
    {"socks", "Socks"},          {"http", "HTTP"},
    {"mieru", "Mieru"},          {"shadowsocks", "Shadowsocks"},
    {"chain", "Chain Proxy"},    {"vmess", "VMess"},
    {"trojan", "Trojan"},        {"vless", "VLESS"},
    {"xray", "VLESS (Xray)"},    {"hysteria", "Hysteria 1"},
    {"hysteria2", "Hysteria 2"}, {"tuic", "TUIC"},
    {"anytls", "AnyTLS"},        {"shadowtls", "ShadowTLS"},
    {"wireguard", "Wireguard"},  {"awg", "AmneziaWG"},
    {"tailscale", "Tailscale"},  {"ssh", "SSH"},
    {"tor", "Tor"},              {"naive", "Naive"},
    {"trusttunnel", "TrustTunnel"}, {"juicity", "Juicity"},
    {"snell", "Snell"},          {"custom", "Custom"},
    {"extracore", "Extra Core"},
};
}  // namespace SingBox
}  // namespace Preset

namespace Configs_network {
QMap<QString, QString> GetHWID(const QString &) { abort(); }
HTTPResponse NetworkRequestHelper::HttpGet(const QString &, bool, const QMap<QString, QString> &,
                                           const QByteArray &) { abort(); }
QString NetworkRequestHelper::GetHeader(const QMap<EnumFieldName, QString> &, const QString &) {
    abort();
}
}  // namespace Configs_network

// ---------------------------------------------------------------------------------------------
// Name resolution. ConfigBuilder resolves outbound server names with getaddrinfo() when it
// builds a config for a URL test (ResolveDomainForTestConfig). Mocking the environment: the
// harnesses must not depend on the host's DNS (results would vary per host and a lookup can
// block for seconds), so only numeric addresses are resolved; a host name fails to resolve,
// which the builder already handles (it keeps the name). Same code path, deterministic result.
#include <dlfcn.h>
#include <netdb.h>
#include <cstring>

extern "C" int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                           struct addrinfo **res) {
    using fn_t = int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    static fn_t real = reinterpret_cast<fn_t>(dlsym(RTLD_NEXT, "getaddrinfo"));
    struct addrinfo h;
    std::memset(&h, 0, sizeof(h));
    if (hints) h = *hints;
    h.ai_flags |= AI_NUMERICHOST;
    if (!real) return EAI_FAIL;
    return real(node, service, &h, res);
}
