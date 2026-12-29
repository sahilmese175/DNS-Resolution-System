#pragma once
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>
using namespace std;

// How much independent evidence supports a piece of cached data.
// Ordered so that max() gives the weakest-trust (most tainted) level.
enum class Trust { CONFIRMED = 0, PROVISIONAL = 1, CONTESTED = 2 };

inline const char* trustName(Trust t) {
    return t == Trust::CONFIRMED ? "CONFIRMED" : t == Trust::PROVISIONAL ? "PROVISIONAL" : "CONTESTED";
}
inline Trust weakest(Trust a, Trust b) { return static_cast<int>(a) >= static_cast<int>(b) ? a : b; }

// Blast-radius-proportional admission: the more names a delegation governs, the more
// independent servers must agree on it before it may be cached for its full lifetime.
class AdmissionPolicy {
public:
    // enum constants (not static const members) so they can be passed to min()/max() without a linker definition
    enum { PROVISIONAL_TTL = 30,    // seconds a not-fully-corroborated entry may live
           MAX_QUORUM = 3,
           MAX_ESCALATION = 2,      // extra servers demanded after conflicts were seen under the same parent zone
           ESCALATION_WINDOW = 300 };  // seconds an escalation lasts before it decays back to the base quorum

    // Number of labels in a zone name: "" = 0 (root), "com" = 1, "co.uk" = 2
    static int labels(const string& zone) {
        if (zone.empty()) return 0;
        return 1 + static_cast<int>(count(zone.begin(), zone.end(), '.'));
    }

    // Public suffixes with more than one label (co.uk, com.au ...). Zones that are themselves a public suffix
    // are registry-level delegations, so they carry the blast radius of a top-level zone even though they have 2 labels.
    static set<string>& suffixes() {
        static set<string> table = {
            "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk", "sch.uk",
            "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "org.nz", "net.nz",
            "co.in", "net.in", "org.in", "ac.in", "gov.in", "co.jp", "ne.jp", "or.jp", "ac.jp",
            "com.br", "net.br", "org.br", "gov.br", "com.cn", "net.cn", "org.cn", "gov.cn",
            "com.mx", "co.za", "com.sg", "com.hk", "co.kr", "com.tr", "com.ar", "co.il"};
        return table;
    }

    // Adds the plain rules of a Public Suffix List file (public_suffix_list.dat). Comments, "*." wildcard rules and
    // "!" exception rules are skipped. Returns the number of rules added.
    static size_t loadPublicSuffixList(const string& path) {
        ifstream in(path.c_str());
        string line;
        size_t added = 0;
        while (getline(in, line)) {
            size_t b = line.find_first_not_of(" \t\r");
            if (b == string::npos) continue;
            line = line.substr(b);
            if (line.compare(0, 2, "//") == 0 || line[0] == '*' || line[0] == '!') continue;
            size_t e = line.find_first_of(" \t\r");
            if (e != string::npos) line.resize(e);
            for (size_t i = 0; i < line.size(); ++i) line[i] = static_cast<char>(tolower(static_cast<unsigned char>(line[i])));
            if (suffixes().insert(line).second) ++added;
        }
        return added;
    }

    // Depth of a zone counted from its public suffix: the suffix itself (com, co.uk) = 1, example.com = 2,
    // example.co.uk = 2, sub.example.co.uk = 3. Without a known multi-label suffix this equals labels().
    static int effectiveDepth(const string& zone) {
        int n = labels(zone);
        if (n <= 1) return n;
        string name = zone;
        while (true) {
            if (suffixes().count(name)) return n - labels(name) + 1;
            size_t dot = name.find('.');
            if (dot == string::npos) break;
            name = name.substr(dot + 1);
        }
        return n;
    }

    // Blast radius in (0,1]: 1.0 for a top-level (or public-suffix) zone, 1/depth below it.
    static double blastRadius(const string& zone) {
        int n = effectiveDepth(zone);
        return n <= 1 ? 1.0 : 1.0 / n;
    }

    // Servers (counting the one that issued the referral) that must return the same delegation:
    // TLD 3, second-level 2, deeper 1. 'escalation' adds servers after conflicts were seen under the same parent zone.
    static int requiredQuorum(const string& zone, int escalation = 0) {
        int k = static_cast<int>(blastRadius(zone) * MAX_QUORUM + 0.999999);
        k = max(1, min(k, static_cast<int>(MAX_QUORUM)));
        k += max(0, min(escalation, static_cast<int>(MAX_ESCALATION)));
        return k;
    }

    // TTL actually granted: the zone's own TTL only when confirmed, otherwise capped.
    static uint32_t grantedTtl(uint32_t zoneTtl, Trust t) {
        if (t == Trust::CONFIRMED) return zoneTtl;
        if (t == Trust::PROVISIONAL) return min(zoneTtl, static_cast<uint32_t>(PROVISIONAL_TTL));
        return 0;                                  // CONTESTED data is never cached
    }
};

// Remembers which upstream servers have given conflicting referrals, so they are asked last.
class ServerReputation {
    unordered_map<string, int> penalty_;
public:
    void penalize(const string& ip) { ++penalty_[ip]; }
    int penalty(const string& ip) const {
        auto it = penalty_.find(ip);
        return it == penalty_.end() ? 0 : it->second;
    }
    void clear() { penalty_.clear(); }
};
