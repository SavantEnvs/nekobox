// sing-box JSON subscription (outbounds / endpoints with detour chains) and SIP008, the two JSON
// object branches of RawUpdater::update(): updateSingBox() and updateSIP008() on the parsed
// object, then export of every imported profile. Builds Configs::Data::Node trees (Json2Bean).
#include "fuzz_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nkfuzz::Init();
    QJsonParseError err{};
    auto doc = QJsonDocument::fromJson(QByteArray(reinterpret_cast<const char *>(data), (qsizetype) size), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) return -1;
    auto obj = doc.object();
    {
        Subscription::RawUpdater u;
        u.updateSingBox(obj, obj["remarks"].toString());
        nkfuzz::ExportAll(u, false);
    }
    {
        Subscription::RawUpdater u;
        u.updateSIP008(obj);
        nkfuzz::ExportAll(u, false);
    }
    return 0;
}
