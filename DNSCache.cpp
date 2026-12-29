// Implementation

#include "DNSCache.h"
#include <algorithm>
#include <iomanip>
#include <iostream>

static const uint32_t MAX_NEGATIVE_TTL = 10800;   // 3 hours
static const uint32_t STALE_ANSWER_TTL = 30;      // TTL given to stale answers (RFC 8767)

string DNSCache::key(const string& domain, uint16_t type) {
    return domain + "|" + toStr(type);
}

CacheResult DNSCache::lookup(const string& domain, uint16_t type) {
    CacheResult result;
    auto it = store_.find(key(domain, type));
    if (it == store_.end()) {
        ++misses_;
        return result;                                     // MISS
    }

    Entry& entry = it->second;
    double age = clock_.now() - entry.storedAt;

    if (age >= entry.ttl) {                                // TTL has run out
        if (!entry.negative && age < entry.ttl + policy_->staleWindow()) {
            result.status = CacheStatus::STALE;            // kept so it can be used if the refresh fails
            result.records = entry.records;
            for (DNSRecord& r : result.records) r.setTTL(STALE_ANSWER_TTL);
        } else {
            store_.erase(it);
            result.status = CacheStatus::EXPIRED;
        }
        ++misses_;
        return result;
    }

    ++hits_;
    if (entry.negative) {
        result.status = CacheStatus::NEGATIVE;
        result.reason = entry.reason;
        return result;
    }

    result.status = CacheStatus::HIT;
    result.records = entry.records;
    uint32_t used = static_cast<uint32_t>(age);
    for (DNSRecord& r : result.records) r.setTTL(r.getTTL() > used ? r.getTTL() - used : 0);
    result.nearExpiry = policy_->prefetchFraction() > 0 &&
                        (entry.ttl - age) <= policy_->prefetchFraction() * entry.ttl;
    return result;
}

void DNSCache::insert(const string& domain, uint16_t type, const vector<DNSRecord>& records) {
    if (records.empty()) return;
    uint32_t ttl = records.front().getTTL();
    for (const DNSRecord& r : records) ttl = min(ttl, r.getTTL());
    if (ttl == 0) return;                                  // TTL 0 means "do not cache"

    Entry entry = {domain, type, records, false, "", clock_.now(), ttl};
    store_[key(domain, type)] = entry;
}

void DNSCache::insert(const DNSRecord& singleRecord) {
    vector<DNSRecord> one(1, singleRecord);
    insert(singleRecord.getName(), singleRecord.getType(), one);
}

void DNSCache::insertNegative(const string& domain, uint16_t type, const string& reason, uint32_t ttl) {
    ttl = min(ttl, MAX_NEGATIVE_TTL);
    if (ttl == 0) return;

    Entry entry = {domain, type, vector<DNSRecord>(), true, reason, clock_.now(), ttl};
    store_[key(domain, type)] = entry;
}

vector<DNSCache::CacheInfo> DNSCache::entries() {
    vector<CacheInfo> list;
    for (auto it = store_.begin(); it != store_.end();) {
        const Entry& e = it->second;
        double age = clock_.now() - e.storedAt;
        double keepUntil = e.ttl + (e.negative ? 0 : policy_->staleWindow());
        if (age >= keepUntil) {                            // too old to ever be used again
            it = store_.erase(it);
            continue;
        }
        if (age < e.ttl) {
            string preview = e.negative ? e.reason : (e.records.empty() ? "" : e.records.front().getValue());
            CacheInfo info = {e.domain, e.type, e.records.size(),
                              static_cast<uint32_t>(e.ttl - age), e.ttl, e.negative, preview};
            list.push_back(info);
        }
        ++it;
    }
    return list;
}

void DNSCache::display() {
    vector<CacheInfo> list = entries();
    if (list.empty()) {
        cout << "Cache is empty.\n";
        return;
    }
    cout << "\n" << left << setw(32) << "Domain" << setw(8) << "Type" << setw(16) << "Content" << "Remaining TTL\n"
         << string(68, '-') << "\n";
    for (const CacheInfo& e : list)
        cout << left << setw(32) << e.domain << setw(8) << DNSRecord::typeToString(e.type)
             << setw(16) << (e.negative ? "no such record" : toStr(e.records) + " record(s)")
             << e.remaining << "s\n";
}

double DNSCache::hitRatio() const {
    size_t total = hits_ + misses_;
    return total ? 100.0 * hits_ / total : 0.0;
}
