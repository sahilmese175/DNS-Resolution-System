#pragma once
#include <memory>
#include <string>
#include <vector>
#include "CachePolicy.h"
using namespace std;

struct PolicyReport {
    string policy;
    size_t queries = 0, answered = 0;
    double hitRatio = 0, meanMs = 0, medianMs = 0, p95Ms = 0;
    size_t upstream = 0, prefetches = 0, staleServed = 0;
};

// Replays the same real-domain traffic under polymorphic cache policies (Unit 4 & Unit 6 OCP)
class PolicyLab {
public:
    static vector<unique_ptr<CachePolicy>> defaultPolicies();
    static vector<PolicyReport> run(size_t queries, bool outage, string& source);
    static vector<PolicyReport> runWithPolicies(size_t queries, bool outage, string& source,
                                                vector<unique_ptr<CachePolicy>> policies);
    static void print(const vector<PolicyReport>& reports);
};
