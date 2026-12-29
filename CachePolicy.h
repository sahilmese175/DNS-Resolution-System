#pragma once
#include <memory>
#include <string>
using namespace std;

// Strategy pattern (Unit 4 Polymorphism + Unit 6 Open-Closed Principle):
// Each policy decides how the cache treats expiring entries.
class CachePolicy {
public:
    virtual ~CachePolicy() {}
    virtual string key() const = 0;
    virtual string name() const = 0;
    virtual double staleWindow() const { return 0; }         // seconds an expired entry may still be served when a refresh fails
    virtual double prefetchFraction() const { return 0; }    // refresh early once this fraction of the TTL is left
};

class StrictTTLPolicy : public CachePolicy {
public:
    string key() const override { return "strict"; }
    string name() const override { return "Strict TTL"; }
};

class ServeStalePolicy : public CachePolicy {
public:
    string key() const override { return "stale"; }
    string name() const override { return "Serve stale (RFC 8767)"; }
    double staleWindow() const override { return 86400; }    // one day
};

class PrefetchPolicy : public CachePolicy {
public:
    string key() const override { return "prefetch"; }
    string name() const override { return "Prefetch (last 10% of TTL)"; }
    double prefetchFraction() const override { return 0.10; }
};

// Open-Closed extension: combines early prefetching with a 1-hour stale fallback window
class BalancedAdaptivePolicy : public CachePolicy {
public:
    string key() const override { return "balanced"; }
    string name() const override { return "Balanced Adaptive (Prefetch 15% + Stale 1h)"; }
    double staleWindow() const override { return 3600; }
    double prefetchFraction() const override { return 0.15; }
};

inline unique_ptr<CachePolicy> createCachePolicy(const string& key) {
    if (key == "stale") return make_unique<ServeStalePolicy>();
    if (key == "prefetch") return make_unique<PrefetchPolicy>();
    if (key == "balanced") return make_unique<BalancedAdaptivePolicy>();
    return make_unique<StrictTTLPolicy>();
}
