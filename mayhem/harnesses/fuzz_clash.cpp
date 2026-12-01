// Clash / Mihomo YAML subscription import (Subscription::RawUpdater::updateClash, the branch
// RawUpdater::update() takes for YAML bodies), then export of every imported proxy.
// updateClash catches YAML::Exception itself, as in production.
#include "fuzz_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    nkfuzz::Init();
    Subscription::RawUpdater u;
    u.updateClash(QString::fromUtf8(reinterpret_cast<const char *>(data), (qsizetype) size));
    nkfuzz::ExportAll(u, false);
    return 0;
}
