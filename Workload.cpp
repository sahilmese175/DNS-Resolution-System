#include "Workload.h"
#include "models/DNSRecord.h"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <fstream>
#include <random>

bool Workload::loadTranco(const string& path, size_t topN) {
    ifstream file(path.c_str());
    if (!file) return false;

    domains_.clear();
    string line;
    while (domains_.size() < topN && getline(file, line)) {
        size_t comma = line.find(',');
        if (comma == string::npos || !isdigit(static_cast<unsigned char>(line[0]))) continue;   // skip headers
        string domain = line.substr(comma + 1);
        while (!domain.empty() && isspace(static_cast<unsigned char>(domain.back()))) domain.pop_back();
        transform(domain.begin(), domain.end(), domain.begin(), ::tolower);
        if (!domain.empty()) domains_.push_back(domain);
    }
    source_ = "Tranco list (" + path + "), top " + toStr(domains_.size());
    return !domains_.empty();
}

void Workload::useBuiltInSample() {
    static const char* sample[] = {
        "google.com", "youtube.com", "facebook.com", "microsoft.com", "apple.com", "amazon.com",
        "wikipedia.org", "instagram.com", "linkedin.com", "netflix.com", "github.com", "cloudflare.com",
        "yahoo.com", "reddit.com", "bing.com", "office.com", "zoom.us", "adobe.com", "spotify.com",
        "stackoverflow.com", "paypal.com", "ebay.com", "twitch.tv", "mozilla.org", "nytimes.com",
        "bbc.com", "cnn.com", "medium.com", "wordpress.com", "dropbox.com", "salesforce.com",
        "oracle.com", "ibm.com", "intel.com", "nvidia.com", "cisco.com", "samsung.com", "tesla.com",
        "python.org", "kernel.org"};
    domains_.assign(sample, sample + sizeof(sample) / sizeof(sample[0]));
    source_ = "built-in sample of " + toStr(domains_.size()) + " popular domains (no Tranco file found)";
}

vector<string> Workload::zipfStream(size_t count, unsigned seed, double skew) const {
    vector<string> stream;
    if (domains_.empty()) return stream;

    vector<double> cumulative;                             // weight of rank r is 1 / r^skew
    double total = 0;
    for (size_t rank = 1; rank <= domains_.size(); ++rank) {
        total += 1.0 / pow(static_cast<double>(rank), skew);
        cumulative.push_back(total);
    }

    mt19937 engine(seed);
    uniform_real_distribution<double> pick(0.0, total);
    for (size_t i = 0; i < count; ++i) {
        size_t index = lower_bound(cumulative.begin(), cumulative.end(), pick(engine)) - cumulative.begin();
        stream.push_back(domains_[min(index, domains_.size() - 1)]);
    }
    return stream;
}
