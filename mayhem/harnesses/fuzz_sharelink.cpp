// One share link (vmess://, vless://, trojan://, ss://, hy2://, tuic://, wg://, ssh://,
// naive+https://, nekoray:// ...), imported the way the app imports a pasted link, then exported
// back to a share link and re-imported (round trip), and built into a sing-box outbound.
// Reaches the per-protocol TryParseLink / ToShareLink code and the query helpers in Utils.cpp.
#include "fuzz_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nkfuzz::Init();
    QString line = QString::fromUtf8(reinterpret_cast<const char *>(data), (qsizetype) size).trimmed();
    Subscription::RawUpdater u;
    u.allow_chains = false;
    u.update(line);
    nkfuzz::ExportAll(u, true);
    return 0;
}
