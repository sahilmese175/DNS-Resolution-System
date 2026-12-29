#pragma once
#include <string>
#include <vector>
using namespace std;

// A list of popular domains used to replay realistic traffic
class Workload {
    vector<string> domains_;
    string source_;

public:
    // Reads a Tranco list: one "rank,domain" line per site. Returns false if the file cannot be used.
    bool loadTranco(const string& path, size_t topN);
    void useBuiltInSample();

    const string& source() const { return source_; }
    size_t size() const { return domains_.size(); }

    // Builds a query stream where popular names appear more often (Zipf distribution).
    // The same seed always gives the same stream, so every policy is tested on identical traffic.
    vector<string> zipfStream(size_t count, unsigned seed = 1, double skew = 1.0) const;
};
