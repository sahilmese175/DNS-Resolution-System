// declaration

#pragma once
#include <string>
#include <unordered_map>
#include <vector>
#include "CachePolicy.h"
#include "TimeSource.h"
#include "models/DNSRecord.h"
using namespace std;

enum class CacheStatus { HIT, NEGATIVE, STALE, MISS, EXPIRED };

struct CacheResult {
    CacheStatus status = CacheStatus::MISS;
    vector<DNSRecord> records;
    string reason;                  // NEGATIVE: "NXDOMAIN" or "NODATA"
    bool nearExpiry = false;        // the prefetch policy wants this entry refreshed soon
};

class DNSCache {
    struct Entry {
        string domain;
        uint16_t type;
        vector<DNSRecord> records;
        bool negative;              // a saved "does not exist" answer
        string reason;
        double storedAt;
        uint32_t ttl;               // valid for the smallest TTL among the records
    };

    unordered_map<string, Entry> store_;
    const TimeSource& clock_;
    const CachePolicy* policy_;
    size_t hits_ = 0, misses_ = 0;

    static string key(const string& domain, uint16_t type);

public:
    struct CacheInfo {
        string domain;
        uint16_t type;
        size_t records;
        uint32_t remaining;         // seconds of TTL left
        uint32_t total;             // full TTL the entry was stored with (for progress bars)
        bool negative;
        string preview;             // first record value or negative reason
    };

    DNSCache(const TimeSource& clock, const CachePolicy& policy)
        : clock_(clock), policy_(&policy) {}

    void setPolicy(const CachePolicy& policy) { policy_ = &policy; }

    CacheResult lookup(const string& domain, uint16_t type);
    void insert(const string& domain, uint16_t type, const vector<DNSRecord>& records);
    void insert(const DNSRecord& singleRecord); // Method overloading (Unit 2)
    void insertNegative(const string& domain, uint16_t type, const string& reason, uint32_t ttl);
    void clear() { store_.clear(); }

    vector<CacheInfo> entries();    // fresh entries only
    void display();

    size_t hits() const { return hits_; }
    size_t misses() const { return misses_; }
    double hitRatio() const;
};
