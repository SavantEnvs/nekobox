// Shared setup for the nekobox subscription/import harnesses.
//
// The harnesses drive nekobox's public import API (Subscription::RawUpdater) the same way the
// app does when it imports a subscription body, clipboard text, a deeplink or a file, and then
// run the export side (ToShareLink, BuildCoreObjSingBox) on every profile it produced.
// Nothing touches the profile database: RawUpdater only collects the parsed profiles in
// `proxies`; the DB is written later by callers (Update/FinalizeChains) that we do not call.
#pragma once

#include <cstddef>
#include <cstdint>
#include <dirent.h>
#include <sched.h>

#include <QString>
#include <QJsonObject>
#include <QJsonDocument>

#include <nekobox/dataStore/Database.hpp>
#include <nekobox/dataStore/DataStore.hpp>
#include <nekobox/dataStore/Utils.hpp>
#include <nekobox/configs/proxy/AbstractBean.hpp>
#include <nekobox/configs/sub/GroupUpdater.hpp>

namespace nkfuzz {

// One-time process setup, following main() in src/gharqad/main.cpp against an empty profile
// store (nk_app_globals.cpp): load the (empty) profile manager, which creates the default group
// and the default routing profile, and create the routing settings. The log/dialog hooks are
// std::function globals the GUI fills in (MainWindow); without a GUI they are empty and calling
// them would throw, so make them no-ops.
// State kept across inputs on purpose: these defaults. RawUpdater never stores what it parsed
// (the harnesses call none of the Save/AddProfile paths), so no input changes them.
//
// LoadManager() saves the new default group and route chain on background threads
// (ProfileManager::AddGroupBatch / AddRouteChain -> runOnNewThread -> Group::Save). In the app
// they finish while the GUI runs; here a one-input run (a Mayhem triage/regression replay) can
// return from main() first, and the still-running Save then reads Group::_map()'s function-local
// static map while exit() destroys it (UBSan invalid-vptr in ~shared_ptr, reported after
// "Executed ... in N ms"). So setup waits until those threads have exited (the process's thread
// count is back to what it was before LoadManager) before the first input runs: no app thread
// outlives setup, and setup state is complete and stable for every input.
inline int ThreadCount() {
    DIR *d = opendir("/proc/self/task");
    if (!d) return -1;
    int n = 0;
    while (struct dirent *e = readdir(d))
        if (e->d_name[0] != '.') n++;
    closedir(d);
    return n;
}

inline void Init() {
    static bool done = false;
    if (done) return;
    done = true;
    MW_show_log = [](const QString &) {};
    MW_dialog_message = [](const QString &, const QString &) {};
    const int threads_before = ThreadCount();
    Configs::profileManager->LoadManager();
    Configs::dataStore->routing = std::make_unique<Configs::Routing>();
    (void) Configs::dataStore->routing->Load();
    if (threads_before > 0)
        while (ThreadCount() > threads_before) sched_yield();
}

// The app adds an imported profile to the current group before it can be started or exported;
// BuildConfig looks the group up. Give the profile the default group's id (without storing it).
inline void PutInDefaultGroup(const std::shared_ptr<Configs::ProxyEntity> &ent) {
    if (!Configs::profileManager->groupsTabOrder.isEmpty())
        ent->gid = Configs::profileManager->groupsTabOrder.first();
}

// Export every imported profile: share link (+ the nekoray:// form) and the sing-box outbound
// object, which is what the app does when you copy a link or start / URL-test a profile.
inline void ExportAll(const Subscription::RawUpdater &u, bool reparse) {
    for (const auto &ent : u.proxies) {
        if (!ent) continue;
        auto bean = ent->bean();
        if (!bean) continue;
        QString link = bean->ToShareLink();
        (void) bean->ToNekorayShareLink();
        (void) bean->BuildCoreObjSingBox();
        if (reparse && !link.isEmpty()) {
            Subscription::RawUpdater again;
            again.allow_chains = false;
            again.update(link);
            for (const auto &e2 : again.proxies) {
                if (e2 && e2->bean()) (void) e2->bean()->BuildCoreObjSingBox();
            }
        }
    }
}

}  // namespace nkfuzz
