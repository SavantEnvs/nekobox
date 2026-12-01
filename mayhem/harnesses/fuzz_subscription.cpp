// Whole subscription importer: Subscription::RawUpdater::update() is where every untrusted
// body lands (HTTP subscription, clipboard, deeplink, QR text, imported file). It unwraps
// base64, sniffs share-link schemes, splits/parses sing-box / Xray / v2rayN JSON, SIP008,
// Clash YAML, WireGuard .conf and nekoray:// links.
#include "fuzz_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nkfuzz::Init();
    Subscription::RawUpdater u;
    u.update(QString::fromUtf8(reinterpret_cast<const char *>(data), (qsizetype) size));
    nkfuzz::ExportAll(u, false);
    return 0;
}
