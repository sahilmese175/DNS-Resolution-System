#include "PolicyLab.h"
#include "DNSResolver.h"
#include "Templates.h"
#include "TimeSource.h"
#include "Workload.h"
#include <algorithm>
#include <iomanip>
#include <iostream>

namespace {
const double SECONDS_BETWEEN_QUERIES = 10;     // simulated time, so a few hundred queries cover over half an hour
}

vector<unique_ptr<CachePolicy>> PolicyLab::defaultPolicies() {
    vector<unique_ptr<CachePolicy>> policies;
    policies.push_back(make_unique<StrictTTLPolicy>());
    policies.push_back(make_unique<ServeStalePolicy>());
    policies.push_back(make_unique<PrefetchPolicy>());
    policies.push_back(make_unique<BalancedAdaptivePolicy>());
    return policies;
}

vector<PolicyReport> PolicyLab::run(size_t queries, bool outage, string& source) {
    return runWithPolicies(queries, outage, source, defaultPolicies());
}

vector<PolicyReport> PolicyLab::runWithPolicies(size_t queries, bool outage, string& source,
                                                vector<unique_ptr<CachePolicy>> policies) {
    Workload workload;
    if (!workload.loadTranco("tranco.csv", 100)) workload.useBuiltInSample();
    source = workload.source();
    vector<string> stream = workload.zipfStream(queries);

    // With an outage, upstream servers are unreachable for part of the run (queries 55% to 70%)
    size_t outageStart = stream.size() * 55 / 100, outageEnd = stream.size() * 70 / 100;

    vector<PolicyReport> reports;
    for (size_t p = 0; p < policies.size(); ++p) {
        SimulatedTime* clock = new SimulatedTime();        // ownership transferred to resolver
        DNSResolver resolver(unique_ptr<TimeSource>(clock), move(policies[p]));
        resolver.setQuiet(true);

        PolicyReport report;
        report.policy = resolver.policy().name();
        cout << "Running policy: " << report.policy << " ..." << endl;

        StatsAccumulator<double> latencyStats;
        for (size_t i = 0; i < stream.size(); ++i) {
            clock->advance(SECONDS_BETWEEN_QUERIES);
            resolver.setOutage(outage && i >= outageStart && i < outageEnd);
            ResolveResult result = resolver.resolve(stream[i], TYPE_A);
            ++report.queries;
            if (result.success) ++report.answered;
            latencyStats.add(result.ms);
        }

        report.hitRatio = resolver.cache().hitRatio();
        report.meanMs = latencyStats.mean();
        report.medianMs = latencyStats.percentile(0.50);
        report.p95Ms = latencyStats.percentile(0.95);
        report.upstream = resolver.upstreamQueries();
        report.prefetches = resolver.prefetchCount();
        report.staleServed = resolver.staleServed();
        reports.push_back(report);
    }
    return reports;
}

void PolicyLab::print(const vector<PolicyReport>& reports) {
    cout << "\n" << left << setw(44) << "Policy" << setw(10) << "Answered" << setw(8) << "Hits"
         << setw(10) << "Median" << setw(10) << "95th" << setw(10) << "Upstream" << setw(10) << "Prefetch" << "Stale\n"
         << string(112, '-') << "\n";
    for (const PolicyReport& r : reports)
        cout << left << setw(44) << r.policy
             << setw(10) << (toStr(r.answered) + "/" + toStr(r.queries))
             << setw(8) << (toStr(static_cast<int>(r.hitRatio + 0.5)) + "%")
             << setw(10) << (toStr(static_cast<int>(r.medianMs + 0.5)) + " ms")
             << setw(10) << (toStr(static_cast<int>(r.p95Ms + 0.5)) + " ms")
             << setw(10) << r.upstream << setw(10) << r.prefetches << r.staleServed << "\n";
}
