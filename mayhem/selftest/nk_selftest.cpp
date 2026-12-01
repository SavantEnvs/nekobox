// Known-answer functional suite for nekobox's subscription import / export code, built from the
// same production translation units as the fuzz harnesses (with normal, unsanitized flags).
// Each case imports a fixed input through Subscription::RawUpdater (the app's import entry point)
// and asserts the profiles it produced: count, type, and fields of the sing-box outbound object
// (BuildCoreObjSingBox) / the exported share link (ToShareLink) / the generated config
// (Configs::BuildConfig). Prints one "PASS|FAIL <case>" line per case and a final
// "SUMMARY passed=N failed=M"; exits 1 if any case failed.
#include <cstdio>
#include <functional>
#include <vector>

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "../harnesses/fuzz_common.hpp"
#include <nekobox/configs/ConfigBuilder.hpp>

namespace {

int g_pass = 0, g_fail = 0;

struct Ctx {
    QString why;
    bool ok = true;
    void expect(bool cond, const QString &what) {
        if (!cond && ok) { ok = false; why = what; }
    }
};

void run(const char *name, const std::function<void(Ctx &)> &fn) {
    Ctx c;
    fn(c);
    if (c.ok) { g_pass++; std::printf("PASS %s\n", name); }
    else { g_fail++; std::printf("FAIL %s: %s\n", name, c.why.toUtf8().constData()); }
}

QJsonObject outbound(const std::shared_ptr<Configs::ProxyEntity> &e) {
    return e->bean()->BuildCoreObjSingBox().outbound;
}

QString j(const QJsonObject &o) { return QString(QJsonDocument(o).toJson(QJsonDocument::Compact)); }

}  // namespace

int main() {
    nkfuzz::Init();

    run("shadowsocks-link", [](Ctx &c) {
        Subscription::RawUpdater u;
        u.update("ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#ss1");
        c.expect(u.proxies.size() == 1, "expected 1 profile");
        if (!c.ok) return;
        auto ob = outbound(u.proxies[0]);
        c.expect(u.proxies[0]->type == "shadowsocks", "type " + u.proxies[0]->type);
        c.expect(ob["type"].toString() == "shadowsocks", "outbound " + j(ob));
        c.expect(ob["server"].toString() == "1.2.3.4", "server " + j(ob));
        c.expect(ob["server_port"].toInt() == 8388, "port " + j(ob));
        c.expect(ob["method"].toString() == "aes-256-gcm", "method " + j(ob));
        c.expect(ob["password"].toString() == "pass", "password " + j(ob));
        c.expect(u.proxies[0]->bean()->ToShareLink().startsWith("ss://"),
                 "link " + u.proxies[0]->bean()->ToShareLink());
    });

    run("vmess-link", [](Ctx &c) {
        Subscription::RawUpdater u;
        // {"v":"2","ps":"test","add":"1.2.3.4","port":"443","id":"11111111-1111-1111-1111-111111111111",
        //  "aid":"0","net":"ws","type":"none","host":"example.com","path":"/","tls":"tls"}
        u.update("vmess://eyJ2IjoiMiIsInBzIjoidGVzdCIsImFkZCI6IjEuMi4zLjQiLCJwb3J0IjoiNDQzIiwiaWQiOiIxMTExMTExMS0xMTExLTExMTEtMTExMS0xMTExMTExMTExMTEiLCJhaWQiOiIwIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJleGFtcGxlLmNvbSIsInBhdGgiOiIvIiwidGxzIjoidGxzIn0=");
        c.expect(u.proxies.size() == 1, "expected 1 profile");
        if (!c.ok) return;
        auto ob = outbound(u.proxies[0]);
        c.expect(ob["type"].toString() == "vmess", "type " + j(ob));
        c.expect(ob["server"].toString() == "1.2.3.4", "server " + j(ob));
        c.expect(ob["server_port"].toInt() == 443, "port " + j(ob));
        c.expect(ob["uuid"].toString() == "11111111-1111-1111-1111-111111111111", "uuid " + j(ob));
        c.expect(ob["transport"].toObject()["type"].toString() == "ws", "transport " + j(ob));
        c.expect(ob["tls"].toObject()["enabled"].toBool(), "tls " + j(ob));
        c.expect(u.proxies[0]->name == "test", "name " + u.proxies[0]->name);
    });

    run("trojan-link-roundtrip", [](Ctx &c) {
        Subscription::RawUpdater u;
        u.update("trojan://secret@example.org:8443?security=tls&sni=sni.example.org#tr");
        c.expect(u.proxies.size() == 1, "expected 1 profile");
        if (!c.ok) return;
        auto link = u.proxies[0]->bean()->ToShareLink();
        Subscription::RawUpdater again;
        again.update(link);
        c.expect(again.proxies.size() == 1, "re-import of " + link);
        if (!c.ok) return;
        auto ob = outbound(again.proxies[0]);
        c.expect(ob["type"].toString() == "trojan", "type " + j(ob));
        c.expect(ob["server"].toString() == "example.org", "server " + j(ob));
        c.expect(ob["server_port"].toInt() == 8443, "port " + j(ob));
        c.expect(ob["password"].toString() == "secret", "password " + j(ob));
        c.expect(ob["tls"].toObject()["server_name"].toString() == "sni.example.org", "sni " + j(ob));
    });

    run("base64-subscription", [](Ctx &c) {
        Subscription::RawUpdater u;
        QString body = "trojan://a@h1.example:1#one\nss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388#two\n";
        u.update(QString::fromLatin1(body.toUtf8().toBase64()));
        c.expect(u.proxies.size() == 2, QString("expected 2 profiles, got %1").arg(u.proxies.size()));
        if (!c.ok) return;
        c.expect(u.proxies[0]->name == "one" && u.proxies[1]->name == "two",
                 "names " + u.proxies[0]->name + "," + u.proxies[1]->name);
    });

    run("singbox-json-envelope", [](Ctx &c) {
        Subscription::RawUpdater u;
        u.update(R"({"outbounds": [{"type": "socks", "tag": "s1", "server": "127.0.0.1", "server_port": 1080}]})");
        c.expect(u.proxies.size() == 1, "expected 1 profile");
        if (!c.ok) return;
        auto ob = outbound(u.proxies[0]);
        c.expect(ob["type"].toString() == "socks", "type " + j(ob));
        c.expect(ob["server"].toString() == "127.0.0.1", "server " + j(ob));
        c.expect(ob["server_port"].toInt() == 1080, "port " + j(ob));
    });

    run("sip008", [](Ctx &c) {
        Subscription::RawUpdater u;
        u.update(R"({"version":1,"servers":[{"server":"10.0.0.1","server_port":8389,"password":"pw","method":"chacha20-ietf-poly1305","remarks":"sip"}]})");
        c.expect(u.proxies.size() == 1, "expected 1 profile");
        if (!c.ok) return;
        auto ob = outbound(u.proxies[0]);
        c.expect(ob["type"].toString() == "shadowsocks", "type " + j(ob));
        c.expect(ob["server"].toString() == "10.0.0.1", "server " + j(ob));
        c.expect(ob["server_port"].toInt() == 8389, "port " + j(ob));
        c.expect(ob["method"].toString() == "chacha20-ietf-poly1305", "method " + j(ob));
    });

    run("clash-yaml", [](Ctx &c) {
        Subscription::RawUpdater u;
        u.update("proxies:\n"
                 "  - name: cl1\n    type: trojan\n    server: 5.6.7.8\n    port: 443\n    password: pw\n    sni: s.example\n"
                 "  - name: cl2\n    type: ss\n    server: 9.9.9.9\n    port: 1234\n    cipher: aes-128-gcm\n    password: x\n");
        c.expect(u.proxies.size() == 2, QString("expected 2 profiles, got %1").arg(u.proxies.size()));
        if (!c.ok) return;
        auto ob = outbound(u.proxies[0]);
        c.expect(ob["type"].toString() == "trojan", "type " + j(ob));
        c.expect(ob["server"].toString() == "5.6.7.8", "server " + j(ob));
        c.expect(ob["server_port"].toInt() == 443, "port " + j(ob));
        c.expect(u.proxies[0]->name == "cl1", "name " + u.proxies[0]->name);
        auto ob2 = outbound(u.proxies[1]);
        c.expect(ob2["method"].toString() == "aes-128-gcm", "method " + j(ob2));
        c.expect(ob2["server_port"].toInt() == 1234, "port2 " + j(ob2));
    });

    run("wireguard-conf", [](Ctx &c) {
        Subscription::RawUpdater u;
        u.update("[Interface]\nPrivateKey = cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ=\nAddress = 10.7.0.2/32\n\n"
                 "[Peer]\nPublicKey = cHVibGljcHVibGljcHVibGljcHVibGljcHVibGljMTI=\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 0.0.0.0/0\n");
        c.expect(u.proxies.size() == 1, QString("expected 1 profile, got %1").arg(u.proxies.size()));
        if (!c.ok) return;
        c.expect(u.proxies[0]->type == "wireguard", "type " + u.proxies[0]->type);
        auto ob = outbound(u.proxies[0]);
        c.expect(j(ob).contains("203.0.113.5"), "endpoint " + j(ob));
        c.expect(j(ob).contains("51820"), "port " + j(ob));
    });

    run("config-builder", [](Ctx &c) {
        Subscription::RawUpdater u;
        u.update("trojan://secret@192.0.2.10:8443?security=tls#cb");
        c.expect(u.proxies.size() == 1, "expected 1 profile");
        if (!c.ok) return;
        nkfuzz::PutInDefaultGroup(u.proxies[0]);
        auto res = Configs::BuildConfig(u.proxies[0], false, true);
        c.expect(res && res->error.isEmpty(), "error " + (res ? res->error : QString("null")));
        if (!c.ok) return;
        auto s = j(res->coreConfig);
        c.expect(res->coreConfig["outbounds"].isArray(), "no outbounds " + s.left(400));
        c.expect(s.contains("192.0.2.10") && s.contains("8443") && s.contains("\"trojan\""),
                 "outbound missing " + s.left(400));
    });

    run("garbage-rejected", [](Ctx &c) {
        Subscription::RawUpdater u;
        u.update("this is not a subscription");
        c.expect(u.proxies.isEmpty(), QString("expected 0 profiles, got %1").arg(u.proxies.size()));
    });

    std::printf("SUMMARY passed=%d failed=%d\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
