#include "DNSResolver.h"
#include "Exceptions.h"
#include "FileManager.h"
#include "servers/RootServer.h"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <set>

namespace {

string currentTimestamp() {
    time_t now = time(nullptr);
    tm* lt = localtime(&now);
    char buf[32] = {0};
    if (lt) strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", lt);
    return string(buf);
}

// Is 'name' equal to 'zone' or inside it? (the root zone "" contains everything)
bool inZone(const string& name, const string& zone) {
    if (zone.empty() || name == zone) return true;
    if (name.size() <= zone.size()) return false;
    size_t start = name.size() - zone.size();
    return name[start - 1] == '.' && name.compare(start, zone.size(), zone) == 0;
}

// Reads the delegation a server returned: the child zone, its NS names and TTL.
// Only delegations inside the server's own zone that cover the queried name are accepted.
void extractReferral(const DNSResponse& reply, const string& domain, const string& parentZone,
                     string& childZone, uint32_t& ttl, vector<string>& nsNames, size_t& untrusted) {
    for (const DNSRecord& r : reply.authority) {
        if (r.getType() != TYPE_NS) continue;
        bool allowed = !r.getName().empty() && r.getName() != parentZone &&
                       inZone(r.getName(), parentZone) && inZone(domain, r.getName());
        if (!allowed) { ++untrusted; continue; }
        if (childZone.empty()) childZone = r.getName();
        if (r.getName() != childZone) continue;
        ttl = r.getTTL();
        nsNames.push_back(r.getValue());
    }
}

// Glue addresses a reply gives for one name server (only those inside the parent zone are trusted)
set<string> glueFor(const DNSResponse& reply, const string& ns, const string& parentZone) {
    set<string> addresses;
    for (const DNSRecord& r : reply.additional)
        if (r.getType() == TYPE_A && r.getName() == ns && inZone(ns, parentZone)) addresses.insert(r.getValue());
    return addresses;
}

enum class Match { AGREE, CONFLICT, NONE };

// Glue addresses the original referral gave for each of its name servers
map<string, set<string> > glueMap(const DNSResponse& reply, const set<string>& names, const string& parentZone) {
    map<string, set<string> > result;
    for (set<string>::const_iterator ns = names.begin(); ns != names.end(); ++ns) result[*ns] = glueFor(reply, *ns, parentZone);
    return result;
}

// Does another server's reply carry the same delegation? Same child zone, same NS set, and glue that overlaps wherever
// both sides give glue. A reply that is not a referral at all is no evidence either way.
Match compareReferral(const DNSResponse& other, const string& domain, const string& parentZone, const string& childZone,
                      const set<string>& expectedNs, const map<string, set<string> >& expectedGlue) {
    if (other.rcode != 0 || !other.answers.empty()) return Match::NONE;
    string otherZone;
    uint32_t otherTtl = 0;
    vector<string> otherNames;
    size_t ignored = 0;
    extractReferral(other, domain, parentZone, otherZone, otherTtl, otherNames, ignored);
    bool same = otherZone == childZone && set<string>(otherNames.begin(), otherNames.end()) == expectedNs;
    for (set<string>::const_iterator ns = expectedNs.begin(); same && ns != expectedNs.end(); ++ns) {
        map<string, set<string> >::const_iterator known = expectedGlue.find(*ns);
        set<string> a = known == expectedGlue.end() ? set<string>() : known->second;
        set<string> b = glueFor(other, *ns, parentZone);
        if (a.empty() || b.empty()) continue;              // glue not given by one side: nothing to compare
        bool overlap = false;
        for (set<string>::const_iterator x = a.begin(); x != a.end(); ++x) if (b.count(*x)) overlap = true;
        if (!overlap) same = false;
    }
    return same ? Match::AGREE : Match::CONFLICT;
}

}  // namespace

DNSResolver::DNSResolver() : DNSResolver(make_unique<SystemTime>(), make_unique<StrictTTLPolicy>()) {}

DNSResolver::DNSResolver(unique_ptr<TimeSource> clock, unique_ptr<CachePolicy> policy)
    : clock_(move(clock)), policy_(move(policy)), cache_(*clock_, *policy_), delegations_(*clock_), recentLog_(100) {
    roots_ = [] { return RootServer::all(); };
}

void DNSResolver::setPolicy(unique_ptr<CachePolicy> policy) {
    if (!policy) return;
    policy_ = move(policy);
    cache_.setPolicy(*policy_);
}

void DNSResolver::setPolicyByKey(const string& key) {
    setPolicy(createCachePolicy(key));
}

void DNSResolver::say(int depth, const string& message) {
    string formatted = string(depth * 4, ' ') + message;
    trace_.push_back(formatted);
    if (observer_) observer_->onTrace(depth, message);
    if (!quiet_) cout << formatted << endl;
}

bool DNSResolver::normalizeDomain(string& d) {
    transform(d.begin(), d.end(), d.begin(), ::tolower);
    size_t p = d.find("://");                              // accept pasted URLs
    if (p != string::npos) d.erase(0, p + 3);
    p = d.find_first_of("/?#");
    if (p != string::npos) d.erase(p);
    p = d.find(':');                                       // strip optional :port suffix
    if (p != string::npos) d.erase(p);
    while (!d.empty() && d.back() == '.') d.pop_back();
    if (d.empty() || d.size() > 253) return false;
    if (d.find('.') == string::npos) return false;         // require at least domain.tld (reject single-label like "5")

    size_t start = 0;
    string lastLabel;
    while (true) {
        size_t dot = d.find('.', start);
        size_t end = (dot == string::npos) ? d.size() : dot;
        if (end == start || end - start > 63) return false;
        if (d[start] == '-' || d[end - 1] == '-') return false;
        for (size_t i = start; i < end; ++i) {
            unsigned char c = d[i];
            if (!isalnum(c) && c != '-' && c != '_') return false;
        }
        lastLabel = d.substr(start, end - start);
        if (dot == string::npos) break;
        start = dot + 1;
    }
    bool tldHasAlpha = false;
    for (size_t i = 0; i < lastLabel.size(); ++i) {
        if (isalpha(static_cast<unsigned char>(lastLabel[i]))) { tldHasAlpha = true; break; }
    }
    if (!tldHasAlpha || lastLabel.size() < 2) return false; // reject IPv4s like 192.168.1.1 and 1-char TLDs
    return true;
}

// Turns "8.8.4.4" into "4.4.8.8.in-addr.arpa"; false when the text is not a dotted IPv4 address
bool DNSResolver::reverseName(const string& ip, string& name) {
    int part[4];
    char extra;
    if (sscanf(ip.c_str(), "%d.%d.%d.%d%c", &part[0], &part[1], &part[2], &part[3], &extra) != 4) return false;
    for (int i = 0; i < 4; ++i) if (part[i] < 0 || part[i] > 255) return false;
    name = toStr(part[3]) + "." + toStr(part[2]) + "." + toStr(part[1]) + "." + toStr(part[0]) + ".in-addr.arpa";
    return true;
}

ResolveResult DNSResolver::resolveReverse(const string& ip) {
    string name;
    if (!reverseName(ip, name)) {
        ResolveResult err;
        err.domain = ip;
        err.error = "Not a valid IPv4 address";
        return err;
    }
    return resolve(name, TYPE_PTR);
}

// ---------- public entry points (with method overloading) ----------

ResolveResult DNSResolver::resolve(const string& domain) {
    return resolve(domain, TYPE_A);
}

ResolveResult DNSResolver::resolve(const string& domain, const string& typeText) {
    uint16_t type = TYPE_A;
    if (!typeText.empty() && !DNSRecord::stringToType(typeText, type)) {
        ResolveResult err;
        err.domain = domain;
        err.error = "Unsupported record type: " + typeText;
        return err;
    }
    return resolve(domain, type);
}

ResolveResult DNSResolver::resolve(string domain, uint16_t type) {
    ResolveResult result;
    auto startTime = chrono::steady_clock::now();
    result.domain = domain;
    if (!normalizeDomain(domain)) {
        result.error = "Invalid domain name";
        return result;
    }
    result.domain = domain;
    hops_.clear();
    trace_.clear();
    shortcut_.clear();
    taint_ = Trust::CONFIRMED;

    say(0, "Resolving " + domain + " (" + DNSRecord::typeToString(type) + ")");
    try {
        result.records = lookup(domain, type, 0, result.cacheStatus);
        result.success = true;
    } catch (const NXDomainException& e) {
        result.error = e.what();
    } catch (const NoDataException& e) {
        result.error = e.what();
    } catch (const SecurityException& e) {
        result.error = e.what();
    } catch (const NetworkException& e) {
        result.error = e.what();
    } catch (const exception& e) {
        result.error = e.what();
    }
    result.hops = hops_;
    result.trace = trace_;
    result.shortcut = shortcut_;
    if (result.success && result.cacheStatus != "HIT") result.trust = trustName(taint_);
    result.ms = chrono::duration<double, milli>(chrono::steady_clock::now() - startTime).count();

    QueryLog entry(domain, DNSRecord::typeToString(type),
                   result.success ? result.cacheStatus : "FAILED", result.ms);
    log_.push_back(entry);
    recentLog_.push(entry);

    if (fileManager_) {
        try {
            fileManager_->appendQueryLog(currentTimestamp(), entry.domain, entry.type, entry.status, entry.ms);
            fileManager_->incrementPersistentCounter();
        } catch (const FileIOException&) {
            // Do not fail DNS resolution if disk logging is unavailable
        }
    }

    runPrefetches();                                       // after the timing, so it does not slow this answer
    return result;
}

// ---------- cache layer ----------

vector<DNSRecord> DNSResolver::lookup(const string& domain, uint16_t type, int depth, string& status) {
    if (depth > MAX_DEPTH) throw DNSException("too many nested lookups (possible loop)");

    say(depth, "[0] Checking DNS cache for " + domain + " (" + DNSRecord::typeToString(type) + ")...");
    CacheResult cached = cache_.lookup(domain, type);

    if (cached.status == CacheStatus::HIT) {
        say(depth, "    Cache Status: HIT");
        status = "HIT";
        if (cached.nearExpiry) prefetchQueue_.push_back(make_pair(domain, type));
        return cached.records;
    }

    if (cached.status == CacheStatus::NEGATIVE) {
        say(depth, "    Cache Status: HIT (saved " + cached.reason + " answer)");
        status = "HIT";
        if (cached.reason == "NXDOMAIN") throw NXDomainException("domain does not exist (NXDOMAIN)");
        throw NoDataException("no " + DNSRecord::typeToString(type) + " record found for this domain");
    }

    status = "MISS";
    if (cached.status == CacheStatus::STALE) {
        say(depth, "    Cache Status: EXPIRED, refreshing...");
        try {
            return fetch(domain, type, depth);
        } catch (const NXDomainException&) {
            throw;
        } catch (const NoDataException&) {
            throw;
        } catch (const DNSException& e) {                  // refresh failed: serve the old answer (RFC 8767)
            say(depth, string("    Refresh failed (") + e.what() + "), serving the saved answer");
            ++staleServed_;
            status = "STALE";
            return cached.records;
        }
    }

    say(depth, cached.status == CacheStatus::EXPIRED ? "    Cache Status: MISS (entry expired)"
                                                      : "    Cache Status: MISS");
    return fetch(domain, type, depth);
}

// Asks the servers, follows a CNAME alias if needed, and saves the answer
vector<DNSRecord> DNSResolver::fetch(const string& domain, uint16_t type, int depth) {
    Trust outer = taint_;                                  // evidence level of the lookup that called us
    taint_ = Trust::CONFIRMED;
    try {
        vector<DNSRecord> answers = fetchTainted(domain, type, depth);
        taint_ = weakest(outer, taint_);
        return answers;
    } catch (...) {
        taint_ = outer;                                    // a failed side lookup must not taint its caller
        throw;
    }
}

vector<DNSRecord> DNSResolver::fetchTainted(const string& domain, uint16_t type, int depth) {
    vector<DNSRecord> answers = iterate(domain, type, depth);

    bool hasWanted = false;
    string cnameTarget;
    for (const DNSRecord& r : answers) {
        if (r.getType() == type) hasWanted = true;
        if (r.getType() == TYPE_CNAME) cnameTarget = r.getValue();
    }
    if (!hasWanted && type != TYPE_CNAME) {
        if (cnameTarget.empty())
            throw NoDataException("no " + DNSRecord::typeToString(type) + " record found for this domain");
        say(depth, "    CNAME -> " + cnameTarget + ", following alias...");
        string unused;
        vector<DNSRecord> more = lookup(cnameTarget, type, depth + 1, unused);
        answers.insert(answers.end(), more.begin(), more.end());
    }

    // Answers that depend on weakly corroborated delegations get a short lifetime, here and downstream
    uint32_t cap = AdmissionPolicy::grantedTtl(0xFFFFFFFFu, taint_);
    for (DNSRecord& r : answers) if (r.getTTL() > cap) r.setTTL(cap);
    if (taint_ == Trust::CONTESTED) {
        say(depth, "    Answer depends on a contested referral: not cached.");
        return answers;
    }
    cache_.insert(domain, type, answers);
    say(depth, taint_ == Trust::CONFIRMED ? "    Record stored in DNS cache."
                                          : string("    Record stored with shortened TTL (") + trustName(taint_) + " delegation).");
    return answers;
}

// ---------- server layer ----------

// Starts from saved name servers when possible, otherwise from the root
vector<DNSRecord> DNSResolver::iterate(const string& domain, uint16_t type, int depth) {
    string zone;
    Trust savedTrust = Trust::CONFIRMED;
    vector<unique_ptr<DNSServer> > servers = delegations_.closest(domain, zone, savedTrust);
    if (servers.empty()) return walk(domain, type, depth, roots_());

    if (savedTrust == Trust::PROVISIONAL) {                // try to earn the missing evidence before relying on it
        Trust upgraded = tryPromote(zone, depth);
        if (upgraded == Trust::CONTESTED) {
            say(depth, "    Saved name servers for \"" + zone + "\" are now contested, starting again from the root");
            return walk(domain, type, depth, roots_());
        }
        savedTrust = upgraded;
    }

    Trust before = taint_;
    taint_ = weakest(taint_, savedTrust);                  // a provisional saved delegation taints what we learn from it
    if (depth == 0) shortcut_ = zone;
    say(depth, "    Using saved name servers for \"" + zone + "\" (root skipped, " + trustName(savedTrust) + ")");
    try {
        return walk(domain, type, depth, move(servers));
    } catch (const NXDomainException&) {
        throw;
    } catch (const NoDataException&) {
        throw;
    } catch (const DNSException&) {
        say(depth, "    Saved name servers failed, starting again from the root");
        delegations_.forget(zone);
        taint_ = before;
        if (depth == 0) shortcut_.clear();
        return walk(domain, type, depth, roots_());
    }
}

// Follows referrals (Root -> TLD -> Authoritative) until a server returns the answer
vector<DNSRecord> DNSResolver::walk(const string& domain, uint16_t type, int depth, vector<unique_ptr<DNSServer> > servers) {
    for (int hop = 1; hop <= MAX_HOPS; ++hop) {
        stable_sort(servers.begin(), servers.end(),        // servers that gave conflicting referrals are asked last
                    [this](const unique_ptr<DNSServer>& a, const unique_ptr<DNSServer>& b) {
                        return reputation_.penalty(a->getIP()) < reputation_.penalty(b->getIP());
                    });
        DNSResponse reply;
        const DNSServer* used = nullptr;
        string lastError;
        int tries = 0;

        for (auto& server : servers) {                     // try up to 6 servers of this stage
            if (tries++ >= 6) break;
            try {
                if (outage_) throw TimeoutException("simulated outage");
                ++upstream_;
                reply = server->query(domain, type);
                if (reply.rcode == 2 || reply.rcode == 5) throw DNSException("server refused or failed");
                used = server.get();
                break;
            } catch (const SecurityException& e) {
                ++forgedRejected_;
                lastError = e.what();
                say(depth, "    " + server->describe() + " rejected: " + lastError);
            } catch (const DNSException& e) {
                lastError = e.what();
                say(depth, "    " + server->describe() + " failed: " + lastError + ", trying next");
            }
        }
        if (used == nullptr) throw DNSException("no server responded (" + lastError + ")");

        say(depth, "[" + toStr(hop) + "] Querying " + used->describe());
        hops_.push_back(Hop(depth, used->role(), used->getName(), used->getIP()));
        size_t usedHop = hops_.size() - 1;

        if (reply.rcode == 3) {
            cacheNegative(reply, domain, type, "NXDOMAIN");
            throw NXDomainException("domain does not exist (NXDOMAIN)");
        }
        if (reply.rcode != 0) throw DNSException("server returned error code " + toStr(int(reply.rcode)));
        if (!reply.answers.empty()) return reply.answers;

        // No answer: this is a referral. Accept only delegations the server is allowed to make.
        string childZone;
        uint32_t nsTtl = 0;
        vector<string> nsNames;
        extractReferral(reply, domain, used->getZone(), childZone, nsTtl, nsNames, untrusted_);
        if (nsNames.empty()) {
            cacheNegative(reply, domain, type, "NODATA");
            throw NoDataException("no " + DNSRecord::typeToString(type) + " record found for this domain");
        }

        // Addresses of the next servers come from glue records, but only trusted inside this server's zone
        vector<unique_ptr<DNSServer> > nextServers;
        for (const string& ns : nsNames)
            for (const DNSRecord& r : reply.additional)
                if (r.getType() == TYPE_A && r.getName() == ns) {
                    if (inZone(ns, used->getZone())) nextServers.push_back(used->nextStage(ns, r.getValue(), childZone));
                    else ++untrusted_;
                }

        if (nextServers.empty()) {                         // no usable glue: look up up to 2 name server addresses
            size_t resolvedNs = 0;
            for (size_t i = 0; i < nsNames.size() && i < 3 && resolvedNs < 2; ++i) {
                try {
                    string unused;
                    bool gotAny = false;
                    for (const DNSRecord& r : lookup(nsNames[i], TYPE_A, depth + 1, unused))
                        if (r.getType() == TYPE_A) {
                            nextServers.push_back(used->nextStage(nsNames[i], r.getValue(), childZone));
                            gotAny = true;
                        }
                    if (gotAny) ++resolvedNs;
                } catch (const exception&) {}
            }
        }
        if (nextServers.empty()) throw DNSException("could not find addresses of the next name servers");

        string evidence;
        shared_ptr<ReferralSpec> spec;
        Trust trust = assessReferral(domain, type, depth, servers, *used, childZone, nsNames, reply, evidence, spec);
        if (spec) spec->ttl = nsTtl;
        hops_[usedHop].evidence = evidence;
        if (trust == Trust::CONTESTED && failClosed_)
            throw SecurityException("servers disagree about the delegation of \"" + childZone + "\" (possible forgery)");
        taint_ = weakest(taint_, trust);
        delegations_.store(childZone, nextServers, nsTtl, trust, spec);
        say(depth, "    Referral -> " + nextServers.front()->role() + " (" + toStr(nextServers.size()) + " servers, " + evidence + ")");
        servers = move(nextServers);
    }
    throw DNSException("too many referrals");
}

Trust DNSResolver::assessReferral(const string& domain, uint16_t type, int depth,
                                  const vector<unique_ptr<DNSServer> >& servers, const DNSServer& used,
                                  const string& childZone, const vector<string>& nsNames,
                                  const DNSResponse& reply, string& evidence, shared_ptr<ReferralSpec>& spec) {
    static const int MAX_EXTRA_QUERIES = 4;                // bounds the cost of one corroboration round
    const string& parentZone = used.getZone();
    const int extra = escalationFor(parentZone);
    const int need = AdmissionPolicy::requiredQuorum(childZone, extra);
    const int baseNeed = AdmissionPolicy::requiredQuorum(childZone);
    const set<string> expected(nsNames.begin(), nsNames.end());
    const map<string, set<string> > glue = glueMap(reply, expected, parentZone);

    int agree = 1, conflict = 0, knownConflict = 0, asked = 0;
    set<string> agreeing;
    agreeing.insert(used.getIP());
    vector<string> dissenters;
    for (const auto& server : servers) {
        if (agree >= need && conflict == 0) break;         // quorum reached
        if (asked >= MAX_EXTRA_QUERIES) break;
        if (server->getIP() == used.getIP() || outage_) continue;
        ++asked;
        ++upstream_;
        ++corroborations_;
        Hop probe(depth, "Corroboration", server->getName(), server->getIP());
        probe.corroboration = true;
        try {
            DNSResponse other = server->query(domain, type);
            Match m = compareReferral(other, domain, parentZone, childZone, expected, glue);
            if (m == Match::NONE) { probe.evidence = "no referral"; hops_.push_back(probe); continue; }
            if (m == Match::AGREE) { ++agree; agreeing.insert(server->getIP()); probe.evidence = "agrees"; }
            else {
                dissenters.push_back(server->getIP());
                if (extra > 0 && reputation_.penalty(server->getIP()) > 0) { ++knownConflict; probe.evidence = "CONFLICT (known dissenter)"; }
                else { ++conflict; probe.evidence = "CONFLICT"; }
            }
        } catch (const SecurityException&) {
            ++forgedRejected_;
            probe.evidence = "rejected";
        } catch (const DNSException&) {
            probe.evidence = "no reply";                   // silence is not evidence either way
        }
        hops_.push_back(probe);
    }

    Trust trust;
    if (conflict > 0) trust = Trust::CONTESTED;
    else if (knownConflict > 0) trust = agree >= baseNeed ? Trust::PROVISIONAL : Trust::CONTESTED;
    else trust = agree >= need ? Trust::CONFIRMED : Trust::PROVISIONAL;
    if (trust == Trust::CONTESTED) {                       // penalise whichever side is in the minority
        if (agree > conflict + knownConflict) for (size_t i = 0; i < dissenters.size(); ++i) reputation_.penalize(dissenters[i]);
        else reputation_.penalize(used.getIP());
        escalate(parentZone);                              // be stricter with this parent zone for a while
    }
    if (trust == Trust::PROVISIONAL) {                     // keep what is needed to earn the missing evidence later
        spec = make_shared<ReferralSpec>();
        spec->parentZone = parentZone;
        spec->childZone = childZone;
        spec->probeDomain = domain;
        spec->probeType = type;
        spec->ns = expected;
        spec->glue = glue;
        spec->agreeing = agreeing;
        spec->need = need;
        spec->receivedAt = clock_->now();
        for (const auto& server : servers) spec->parents.push_back(server->clone());
    }
    if (trust == Trust::CONFIRMED) ++confirmed_;
    else if (trust == Trust::PROVISIONAL) ++provisional_;
    else ++contested_;
    evidence = string(trustName(trust)) + " " + toStr(agree) + "/" + toStr(need) + (extra ? " (escalated +" + toStr(extra) + ")" : "");
    return trust;
}

Trust DNSResolver::tryPromote(const string& zone, int depth) {
    shared_ptr<ReferralSpec> spec = delegations_.spec(zone);
    if (!spec || outage_) return Trust::PROVISIONAL;
    int asked = 0;
    const int extra = escalationFor(spec->parentZone);
    const int need = min(spec->need, AdmissionPolicy::requiredQuorum(spec->childZone, extra));
    const int baseNeed = AdmissionPolicy::requiredQuorum(spec->childZone);
    for (const auto& server : spec->parents) {
        if (asked >= PROMOTION_PROBES || static_cast<int>(spec->agreeing.size()) >= need) break;
        if (spec->agreeing.count(server->getIP())) continue;
        ++asked;
        ++upstream_;
        ++corroborations_;
        Hop probe(depth, "Corroboration", server->getName(), server->getIP());
        probe.corroboration = true;
        try {
            DNSResponse other = server->query(spec->probeDomain, spec->probeType);
            Match m = compareReferral(other, spec->probeDomain, spec->parentZone, spec->childZone, spec->ns, spec->glue);
            if (m == Match::AGREE) { spec->agreeing.insert(server->getIP()); probe.evidence = "agrees (promotion)"; }
            else if (m == Match::NONE) probe.evidence = "no referral";
            else if (extra > 0 && reputation_.penalty(server->getIP()) > 0 && static_cast<int>(spec->agreeing.size()) >= baseNeed)
                probe.evidence = "CONFLICT (known dissenter, ignored)";
            else {
                probe.evidence = "CONFLICT";
                hops_.push_back(probe);
                if (spec->agreeing.size() > 1) reputation_.penalize(server->getIP());
                else for (set<string>::const_iterator ip = spec->agreeing.begin(); ip != spec->agreeing.end(); ++ip) reputation_.penalize(*ip);
                escalate(spec->parentZone);
                ++contested_;
                delegations_.forget(zone);
                return Trust::CONTESTED;
            }
        } catch (const SecurityException&) {
            ++forgedRejected_;
            probe.evidence = "rejected";
        } catch (const DNSException&) {
            probe.evidence = "no reply";
        }
        hops_.push_back(probe);
    }
    if (static_cast<int>(spec->agreeing.size()) >= need && delegations_.promote(zone)) {
        ++promotions_;
        say(depth, "    Delegation for \"" + zone + "\" promoted to CONFIRMED (" + toStr(spec->agreeing.size()) + "/" + toStr(need) + ")");
        return Trust::CONFIRMED;
    }
    return Trust::PROVISIONAL;
}

int DNSResolver::escalationFor(const string& parentZone) const {
    map<string, pair<int, double> >::const_iterator it = escalation_.find(parentZone);
    if (it == escalation_.end() || clock_->now() >= it->second.second) return 0;
    return it->second.first;
}

void DNSResolver::escalate(const string& parentZone) {
    int level = min(escalationFor(parentZone) + 1, static_cast<int>(AdmissionPolicy::MAX_ESCALATION));
    escalation_[parentZone] = make_pair(level, clock_->now() + AdmissionPolicy::ESCALATION_WINDOW);
    ++escalations_;
}

void DNSResolver::cacheNegative(const DNSResponse& reply, const string& domain, uint16_t type, const string& reason) {
    for (const DNSRecord& r : reply.authority)
        if (r.getType() == TYPE_SOA && inZone(domain, r.getName())) {
            cache_.insertNegative(domain, type, reason, r.getTTL());
            return;
        }
}

void DNSResolver::runPrefetches() {
    vector<pair<string, uint16_t> > queue;
    queue.swap(prefetchQueue_);
    for (size_t i = 0; i < queue.size(); ++i) {
        try {
            fetch(queue[i].first, queue[i].second, 0);
            ++prefetches_;
        } catch (const exception&) {}
    }
}

void DNSResolver::showStats() const {
    cout << "\nCache policy              : " << policy_->name()
         << "\nCache hits                : " << cache_.hits()
         << "\nCache misses              : " << cache_.misses()
         << "\nHit ratio                 : " << fixed << setprecision(1) << cache_.hitRatio() << "%"
         << "\nSaved name-server groups  : " << delegations_.size()
         << "\nQueries sent to servers   : " << upstream_
         << "\nReferrals confirmed       : " << confirmed_
         << "\nReferrals provisional     : " << provisional_
         << "\nReferrals contested       : " << contested_
         << "\nProvisional promoted      : " << promotions_
         << "\nQuorum escalations        : " << escalations_
         << "\nCorroboration queries     : " << corroborations_
         << "\nForged replies rejected   : " << forgedRejected_
         << "\nUntrusted records ignored : " << untrusted_ << "\n";

    if (log_.empty()) return;
    cout << "\n" << left << setw(32) << "Query log" << setw(8) << "Type" << setw(10) << "Status" << "Time\n"
         << string(62, '-') << "\n";
    for (const QueryLog& q : log_)
        cout << left << setw(32) << q.domain << setw(8) << q.type << setw(10) << q.status
             << fixed << setprecision(1) << q.ms << " ms\n";
}

// Friend function (Unit 2): directly accesses private internals of DNSResolver
void printResolverDiagnostics(const DNSResolver& r, ostream& out) {
    out << "\n=== OOP & Resolver Internal Diagnostics ===\n"
        << "Active CachePolicy       : " << r.policy_->name() << " (key=" << r.policy_->key() << ")\n"
        << "Fail-Closed Mode         : " << (r.failClosed_ ? "Enabled" : "Disabled") << "\n"
        << "RingBuffer Usage         : " << r.recentLog_.size() << " / " << r.recentLog_.capacity() << "\n"
        << "Active Escalated Zones   : " << r.escalation_.size() << "\n"
        << "DNSRecord Active/Total   : " << DNSRecord::activeInstances() << " / " << DNSRecord::totalCreated() << "\n"
        << "DNSServer Queries Total  : " << DNSServer::totalQueriesExecuted() << "\n";
}
