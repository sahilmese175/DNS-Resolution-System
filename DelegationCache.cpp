#include "DelegationCache.h"

void DelegationCache::store(const string& zone, const vector<unique_ptr<DNSServer>>& servers, uint32_t ttl, Trust trust,
                            shared_ptr<ReferralSpec> spec) {
    ttl = AdmissionPolicy::grantedTtl(ttl, trust);
    if (ttl == 0) return;
    auto existing = zones_.find(zone);                     // never let weaker evidence overwrite a confirmed entry
    if (existing != zones_.end() && clock_.now() < existing->second.expiresAt &&
        existing->second.trust == Trust::CONFIRMED && trust != Trust::CONFIRMED) return;
    Entry entry;
    for (const auto& server : servers) entry.servers.push_back(server->clone());
    entry.expiresAt = clock_.now() + ttl;
    entry.trust = trust;
    if (trust == Trust::PROVISIONAL) entry.spec = spec;
    zones_[zone] = move(entry);
}

shared_ptr<ReferralSpec> DelegationCache::spec(const string& zone) {
    auto it = zones_.find(zone);
    if (it == zones_.end() || clock_.now() >= it->second.expiresAt || it->second.trust != Trust::PROVISIONAL) return nullptr;
    return it->second.spec;
}

bool DelegationCache::promote(const string& zone) {
    auto it = zones_.find(zone);
    if (it == zones_.end() || it->second.trust != Trust::PROVISIONAL || !it->second.spec) return false;
    double expiry = it->second.spec->receivedAt + AdmissionPolicy::grantedTtl(it->second.spec->ttl, Trust::CONFIRMED);
    if (expiry <= clock_.now()) return false;              // the data's own lifetime is already over
    it->second.expiresAt = expiry;
    it->second.trust = Trust::CONFIRMED;
    it->second.spec.reset();
    return true;
}

vector<unique_ptr<DNSServer>> DelegationCache::closest(const string& domain, string& zoneFound, Trust& trust) {
    vector<unique_ptr<DNSServer>> result;
    string name = domain;
    while (true) {                                         // try a.b.com, then b.com, then com
        auto it = zones_.find(name);
        if (it != zones_.end()) {
            if (clock_.now() < it->second.expiresAt) {
                zoneFound = name;
                trust = it->second.trust;
                for (const auto& server : it->second.servers) result.push_back(server->clone());
                return result;
            }
            zones_.erase(it);                              // expired
        }
        size_t dot = name.find('.');
        if (dot == string::npos) break;
        name = name.substr(dot + 1);
    }
    return result;
}

vector<DelegationInfo> DelegationCache::entries() {
    vector<DelegationInfo> out;
    double now = clock_.now();
    for (auto it = zones_.begin(); it != zones_.end();) {
        if (now >= it->second.expiresAt) {
            it = zones_.erase(it);
            continue;
        }
        DelegationInfo info;
        info.zone = it->first;
        info.trust = trustName(it->second.trust);
        info.remaining = static_cast<uint32_t>(it->second.expiresAt - now);
        for (const auto& s : it->second.servers) {
            info.servers.push_back(s->getName() + " (" + s->getIP() + ")");
        }
        out.push_back(info);
        ++it;
    }
    return out;
}
