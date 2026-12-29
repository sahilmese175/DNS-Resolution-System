#pragma once
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>
#include "AdmissionPolicy.h"
#include "TimeSource.h"
#include "servers/DNSServer.h"
using namespace std;

// Everything needed to corroborate a saved delegation later: who issued it, what it said, and who has vouched for it.
struct ReferralSpec {
    string parentZone, childZone;
    string probeDomain;                       // the query that produced the referral (replayed to other parent servers)
    uint16_t probeType = 1;
    set<string> ns;                           // delegated name-server names
    map<string, set<string>> glue;            // glue addresses given for each name server
    set<string> agreeing;                     // IPs of parent-side servers that returned this same referral
    int need = 1;                             // quorum that was required when the referral arrived
    uint32_t ttl = 0;                         // the delegation's own NS TTL
    double receivedAt = 0;                    // when the referral was first received
    vector<unique_ptr<DNSServer>> parents;    // the parent-side servers that can still be asked
};

struct DelegationInfo {
    string zone;
    string trust;
    uint32_t remaining = 0;
    vector<string> servers;
};

// Remembers which name servers handle a zone (for example "com"), so later lookups
// can skip the root and TLD stages instead of always starting from the top.
class DelegationCache {
    struct Entry {
        vector<unique_ptr<DNSServer>> servers;
        double expiresAt;
        Trust trust;
        shared_ptr<ReferralSpec> spec;        // kept only for PROVISIONAL entries, so they can be promoted later
    };

    unordered_map<string, Entry> zones_;
    const TimeSource& clock_;

public:
    explicit DelegationCache(const TimeSource& clock) : clock_(clock) {}

    void store(const string& zone, const vector<unique_ptr<DNSServer>>& servers, uint32_t ttl, Trust trust,
               shared_ptr<ReferralSpec> spec = nullptr);
    shared_ptr<ReferralSpec> spec(const string& zone);
    bool promote(const string& zone);
    vector<unique_ptr<DNSServer>> closest(const string& domain, string& zoneFound, Trust& trust);
    vector<DelegationInfo> entries();
    void forget(const string& zone) { zones_.erase(zone); }
    void clear() { zones_.clear(); }
    size_t size() const { return zones_.size(); }
};
