// Import a subscription body (RawUpdater::update) and run the sing-box/Xray config generator on
// every imported profile, as the app does for "export config" and for URL tests:
// Configs::BuildConfig(ent, forTest, forExport) with the default settings and routing.
#include "fuzz_common.hpp"
#include <nekobox/configs/ConfigBuilder.hpp>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nkfuzz::Init();
    Subscription::RawUpdater u;
    u.allow_chains = false;
    u.update(QString::fromUtf8(reinterpret_cast<const char *>(data), (qsizetype) size));
    for (const auto &ent : u.proxies) {
        if (!ent) continue;
        nkfuzz::PutInDefaultGroup(ent);
        (void) Configs::BuildConfig(ent, false, true);
        (void) Configs::BuildConfig(ent, true, false);
    }
    return 0;
}
