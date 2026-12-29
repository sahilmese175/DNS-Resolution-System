#pragma once
#include <functional>
#include <iosfwd>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include "AdmissionPolicy.h"
#include "CachePolicy.h"
#include "DNSCache.h"
#include "DelegationCache.h"
#include "Interfaces.h"
#include "Templates.h"
#include "TimeSource.h"
using namespace std;

// Forward declarations (Unit 2)
class FileManager;

struct Hop {                    // one server contacted during resolution
    int depth;                  // 0 = main lookup, 1+ = side lookup (alias or name server address)
    string role, name, ip;
    bool corroboration = false; // true: an extra query made only to check another server's referral
    string evidence;            // e.g. "CONFIRMED 3/3" or "PROVISIONAL 1/3" (set on the hop that issued a referral)
    Hop(int d = 0, string r = "", string n = "", string i = "") : depth(d), role(r), name(n), ip(i) {}
};

struct ResolveResult {
    bool success = false;
    string cacheStatus = "MISS";    // HIT, MISS or STALE
    string shortcut;                // zone whose saved name servers were used instead of the root
    string trust = "CACHED";        // CONFIRMED / PROVISIONAL for freshly resolved answers, CACHED for cache hits
    string domain;
    vector<DNSRecord> records;
    vector<Hop> hops;
    vector<string> trace;           // step-by-step trace lines for UI inspection
    string error;
    double ms = 0;
};

class DNSResolver {
public:
    struct QueryLog {
        string domain, type, status;
        double ms;
        QueryLog(string d = "", string t = "", string s = "", double m = 0)
            : domain(d), type(t), status(s), ms(m) {}
    };

private:
    unique_ptr<TimeSource> clock_;
    unique_ptr<CachePolicy> policy_;
    DNSCache cache_;
    DelegationCache delegations_;

    vector<QueryLog> log_;
    RingBuffer<QueryLog> recentLog_;
    vector<Hop> hops_;
    vector<string> trace_;
    string shortcut_;
    Trust taint_ = Trust::CONFIRMED;     // weakest evidence used by the lookup in progress
    ServerReputation reputation_;
    function<vector<unique_ptr<DNSServer> >()> roots_;
    IResolutionObserver* observer_ = nullptr;
    FileManager* fileManager_ = nullptr;
    bool failClosed_ = true;              // contested referral: abort (true) or use once without caching (false)
    vector<pair<string, uint16_t> > prefetchQueue_;
    map<string, pair<int, double> > escalation_;   // parent zone -> (extra servers demanded, time the escalation ends)

    bool quiet_ = false;
    bool outage_ = false;           // test switch: pretend every upstream server is unreachable
    size_t upstream_ = 0, prefetches_ = 0, staleServed_ = 0, forgedRejected_ = 0, untrusted_ = 0;
    size_t corroborations_ = 0, confirmed_ = 0, provisional_ = 0, contested_ = 0;
    size_t promotions_ = 0, escalations_ = 0;

    static const int MAX_DEPTH = 8;
    static const int MAX_HOPS = 12;
    static const int PROMOTION_PROBES = 2;     // extra queries one use of a PROVISIONAL delegation may spend earning evidence

    void say(int depth, const string& message);
    vector<DNSRecord> lookup(const string& domain, uint16_t type, int depth, string& status);
    vector<DNSRecord> fetch(const string& domain, uint16_t type, int depth);
    vector<DNSRecord> fetchTainted(const string& domain, uint16_t type, int depth);
    vector<DNSRecord> iterate(const string& domain, uint16_t type, int depth);
    vector<DNSRecord> walk(const string& domain, uint16_t type, int depth, vector<unique_ptr<DNSServer> > servers);
    void cacheNegative(const DNSResponse& reply, const string& domain, uint16_t type, const string& reason);
    void runPrefetches();
    Trust assessReferral(const string& domain, uint16_t type, int depth,
                         const vector<unique_ptr<DNSServer> >& servers, const DNSServer& used,
                         const string& childZone, const vector<string>& nsNames,
                         const DNSResponse& reply, string& evidence, shared_ptr<ReferralSpec>& spec);
    Trust tryPromote(const string& zone, int depth);
    int escalationFor(const string& parentZone) const;
    void escalate(const string& parentZone);

public:
    DNSResolver();
    DNSResolver(unique_ptr<TimeSource> clock, unique_ptr<CachePolicy> policy);

    // Method overloading (Unit 2): resolve by (domain, type), (domain), or (domain, typeName)
    ResolveResult resolve(string domain, uint16_t type);
    ResolveResult resolve(const string& domain);
    ResolveResult resolve(const string& domain, const string& typeText);
    // Reverse lookup: "8.8.8.8" is asked as 8.8.8.8.in-addr.arpa (PTR)
    ResolveResult resolveReverse(const string& ip);
    static bool reverseName(const string& ip, string& name);   // IPv4 text -> in-addr.arpa name

    DNSCache& cache() { return cache_; }
    const CachePolicy& policy() const { return *policy_; }
    void setPolicy(unique_ptr<CachePolicy> policy);
    void setPolicyByKey(const string& key);
    void setObserver(IResolutionObserver* observer) { observer_ = observer; }
    void setFileManager(FileManager* fm) { fileManager_ = fm; }

    const vector<QueryLog>& queryLog() const { return log_; }
    vector<QueryLog> recentLogs() const { return recentLog_.items(); }
    vector<DelegationInfo> delegations() { return delegations_.entries(); }

    void setQuiet(bool quiet) { quiet_ = quiet; }
    void setOutage(bool outage) { outage_ = outage; }
    void setFailClosed(bool failClosed) { failClosed_ = failClosed; }
    bool failClosed() const { return failClosed_; }
    // Replace the starting servers (used by tests to run against a scripted hierarchy)
    void setRootProvider(function<vector<unique_ptr<DNSServer> >()> provider) { roots_ = provider; }

    size_t upstreamQueries() const { return upstream_; }
    size_t prefetchCount() const { return prefetches_; }
    size_t staleServed() const { return staleServed_; }
    size_t forgedRejected() const { return forgedRejected_; }
    size_t untrustedIgnored() const { return untrusted_; }
    size_t delegationCount() const { return delegations_.size(); }
    size_t corroborationQueries() const { return corroborations_; }
    size_t confirmedReferrals() const { return confirmed_; }
    size_t provisionalReferrals() const { return provisional_; }
    size_t contestedReferrals() const { return contested_; }
    size_t promotions() const { return promotions_; }           // PROVISIONAL delegations later confirmed by more evidence
    size_t escalations() const { return escalations_; }         // times a conflict raised the quorum for a parent zone
    // Quorum currently required for a referral that 'parentZone' gives for 'childZone' (includes any active escalation)
    int effectiveQuorum(const string& childZone, const string& parentZone) const {
        return AdmissionPolicy::requiredQuorum(childZone, escalationFor(parentZone));
    }

    void showCache() { cache_.display(); }
    void clearCache() { cache_.clear(); delegations_.clear(); }
    void showStats() const;

    static bool normalizeDomain(string& domain);

    // Friend function (Unit 2): inspects private escalation/reputation/ring-buffer state
    friend void printResolverDiagnostics(const DNSResolver& resolver, ostream& out);
};
