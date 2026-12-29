// Tests for blast-radius-proportional referral corroboration, run against a scripted DNS hierarchy.
// Build: see tests/run_tests.sh
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include "DNSResolver.h"
#include "Exceptions.h"
#include "FileManager.h"
#include "Templates.h"
#include "TimeSource.h"
#include "servers/DNSServer.h"
#include <cstdio>
#include <cstring>
using namespace std;

typedef function<DNSResponse(const string&, uint16_t)> Handler;
struct FakeNet {
    map<string, Handler> hosts;   // ip -> behaviour
    map<string, int> hits;        // ip -> queries received
};

class FakeServer : public DNSServer {
    FakeNet* net_;
    string stage_;
public:
    FakeServer(string name, string ip, string zone, FakeNet* net, string stage)
        : DNSServer(name, ip, zone), net_(net), stage_(stage) {}
    string role() const override { return stage_; }
    unique_ptr<DNSServer> nextStage(const string& n, const string& ip, const string& z) const override {
        string next = stage_ == "Root Server" ? "TLD Server" : "Authoritative Server";
        return make_unique<FakeServer>(n, ip, z, net_, next);
    }
    unique_ptr<DNSServer> clone() const override { return make_unique<FakeServer>(*this); }
    DNSResponse query(const string& d, uint16_t t) const override {
        net_->hits[ip_]++;
        auto it = net_->hosts.find(ip_);
        if (it == net_->hosts.end()) throw TimeoutException("fake: no such host");
        return it->second(d, t);
    }
};

static DNSResponse referral(const string& zone, const string& ns, const string& glueIp, uint32_t ttl = 3600) {
    DNSResponse r; r.isResponse = true;
    r.authority.push_back(DNSRecord(zone, TYPE_NS, ns, ttl));
    r.additional.push_back(DNSRecord(ns, TYPE_A, glueIp, ttl));
    return r;
}
// Referral listing three name servers (a/b/c.<base>) at 10.1.0.1-3, like a real TLD delegation
static DNSResponse referral3(const string& zone, const string& base, uint32_t ttl = 3600) {
    DNSResponse r; r.isResponse = true;
    for (int i = 1; i <= 3; ++i) {
        string ns = string(1, char('a' + i - 1)) + "." + base;
        r.authority.push_back(DNSRecord(zone, TYPE_NS, ns, ttl));
        r.additional.push_back(DNSRecord(ns, TYPE_A, "10.1.0." + toStr(i), ttl));
    }
    return r;
}
static DNSResponse answer(const string& name, const string& ip, uint32_t ttl = 300) {
    DNSResponse r; r.isResponse = true;
    r.answers.push_back(DNSRecord(name, TYPE_A, ip, ttl));
    return r;
}

static bool endsWith(const string& s, const string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// Honest hierarchy: 3 roots, 3 .com servers, one authoritative for example.com, one for sub.example.com
static void buildHonest(FakeNet& net) {
    for (int i = 1; i <= 3; ++i) {
        string ip = "10.0.0." + toStr(i);
        net.hosts[ip] = [](const string& d, uint16_t) {
            if (endsWith(d, "com")) return referral3("com", "gtld.net");
            DNSResponse nx; nx.isResponse = true; nx.rcode = 3; return nx; };
    }
    for (int i = 1; i <= 3; ++i) {
        string ip = "10.1.0." + toStr(i);
        net.hosts[ip] = [](const string& d, uint16_t) {
            if (endsWith(d, "sub.example.com") || endsWith(d, "example.com")) return referral("example.com", "ns1.example.com", "10.2.0.1");
            DNSResponse nx; nx.isResponse = true; nx.rcode = 3; return nx; };
    }
    net.hosts["10.2.0.1"] = [](const string& d, uint16_t) {
        if (endsWith(d, "sub.example.com")) return referral("sub.example.com", "ns.sub.example.com", "10.3.0.1");
        return answer(d, "93.184.216.34"); };
    net.hosts["10.3.0.1"] = [](const string& d, uint16_t) { return answer(d, "10.9.9.9"); };
}

static vector<unique_ptr<DNSServer> > roots(FakeNet* net) {
    vector<unique_ptr<DNSServer> > v;
    for (int i = 1; i <= 3; ++i) v.push_back(make_unique<FakeServer>("root" + toStr(i), "10.0.0." + toStr(i), "", net, "Root Server"));
    return v;
}

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { cout << "  FAIL line " << __LINE__ << ": " #cond "\n"; ++failures; } } while (0)

static size_t probes(const ResolveResult& r) { size_t n = 0; for (size_t i = 0; i < r.hops.size(); ++i) if (r.hops[i].corroboration) ++n; return n; }

static unique_ptr<DNSResolver> makeResolver(FakeNet& net, SimulatedTime*& clock) {
    clock = new SimulatedTime();
    unique_ptr<DNSResolver> r(new DNSResolver(unique_ptr<TimeSource>(clock), make_unique<StrictTTLPolicy>()));
    r->setQuiet(true);
    FakeNet* p = &net;
    r->setRootProvider([p] { return roots(p); });
    return r;
}

int main() {
    SimulatedTime* clock;

    cout << "1. quorum is proportional to blast radius\n";
    CHECK(AdmissionPolicy::requiredQuorum("com") == 3);
    CHECK(AdmissionPolicy::requiredQuorum("example.com") == 2);
    CHECK(AdmissionPolicy::requiredQuorum("sub.example.com") == 1);
    CHECK(AdmissionPolicy::requiredQuorum("a.b.example.com") == 1);

    cout << "2. honest hierarchy: confirmed, corroboration cost paid once, then reused\n";
    {
        FakeNet net; buildHonest(net);
        auto r = makeResolver(net, clock);
        ResolveResult a = r->resolve("www.example.com", TYPE_A);
        CHECK(a.success); CHECK(a.trust == "CONFIRMED"); CHECK(probes(a) == 3);   // 2 for com, 1 for example.com
        CHECK(r->delegationCount() == 2);
        ResolveResult b = r->resolve("mail.example.com", TYPE_A);
        CHECK(b.success); CHECK(probes(b) == 0); CHECK(b.shortcut == "example.com");
        CHECK(b.hops.size() == 1);
    }

    cout << "3. forged referral from one .com server: fail closed, nothing poisoned, culprit demoted\n";
    {
        FakeNet net; buildHonest(net);
        net.hosts["10.1.0.1"] = [](const string&, uint16_t) { return referral("example.com", "ns.evil.com", "6.6.6.6"); };
        net.hosts["6.6.6.6"] = [](const string& d, uint16_t) { return answer(d, "6.6.6.6"); };
        auto r = makeResolver(net, clock);
        ResolveResult a = r->resolve("www.example.com", TYPE_A);
        CHECK(!a.success); CHECK(r->contestedReferrals() == 1);
        CHECK(net.hits["6.6.6.6"] == 0);                       // forged server never contacted
        CHECK(r->delegationCount() == 1);                      // only the confirmed .com delegation was kept
        ResolveResult b = r->resolve("www.example.com", TYPE_A);   // second try: honest servers asked first
        CHECK(b.success); CHECK(b.records.size() == 1 && b.records[0].getValue() == "93.184.216.34");
        CHECK(b.trust == "PROVISIONAL");                       // the conflict raised the .com quorum to 3 for a while; only 2 honest servers
        CHECK(b.records[0].getTTL() == 30u);                   // exist, so the result is kept only briefly (never a hard failure)
    }

    cout << "4. same attack, fail-open: answer used once but never cached\n";
    {
        FakeNet net; buildHonest(net);
        net.hosts["10.1.0.1"] = [](const string&, uint16_t) { return referral("example.com", "ns.evil.com", "6.6.6.6"); };
        net.hosts["6.6.6.6"] = [](const string& d, uint16_t) { return answer(d, "6.6.6.6"); };
        auto r = makeResolver(net, clock);
        r->setFailClosed(false);
        ResolveResult a = r->resolve("www.example.com", TYPE_A);
        CHECK(a.success); CHECK(a.trust == "CONTESTED");
        CHECK(a.records.size() == 1 && a.records[0].getTTL() == 0);   // downstream told not to cache
        CHECK(r->delegationCount() == 1);
        CHECK(r->cache().lookup("www.example.com", TYPE_A).status == CacheStatus::MISS);
    }

    cout << "5. unreachable siblings: provisional, short TTL on delegation and answer, re-checked later\n";
    {
        FakeNet net; buildHonest(net);
        net.hosts.erase("10.1.0.2"); net.hosts.erase("10.1.0.3");
        auto r = makeResolver(net, clock);
        ResolveResult a = r->resolve("www.example.com", TYPE_A);
        CHECK(a.success); CHECK(a.trust == "PROVISIONAL");
        CHECK(a.records[0].getTTL() == 30u);   // answer had 300s
        clock->advance(31);                                    // provisional delegation has now expired
        net.hosts["10.1.0.2"] = net.hosts["10.1.0.1"];
        net.hosts["10.1.0.3"] = net.hosts["10.1.0.1"];
        ResolveResult b = r->resolve("zzz.example.com", TYPE_A);
        CHECK(b.success); CHECK(b.trust == "CONFIRMED");       // evidence now sufficient
    }

    cout << "6. deep zone needs no corroboration\n";
    {
        FakeNet net; buildHonest(net);
        auto r = makeResolver(net, clock);
        ResolveResult a = r->resolve("www.sub.example.com", TYPE_A);
        CHECK(a.success); CHECK(a.records[0].getValue() == "10.9.9.9");
        CHECK(probes(a) == 3);                                 // com: 2, example.com: 1, sub.example.com: 0
    }

    cout << "7. weaker evidence never overwrites a confirmed delegation; contested is never stored\n";
    {
        SimulatedTime clk;
        DelegationCache cache(clk);
        FakeNet net;
        vector<unique_ptr<DNSServer> > good, other;
        good.push_back(make_unique<FakeServer>("good", "10.1.0.1", "com", &net, "TLD Server"));
        other.push_back(make_unique<FakeServer>("other", "10.1.0.9", "com", &net, "TLD Server"));
        cache.store("com", good, 3600, Trust::CONFIRMED);
        cache.store("com", other, 3600, Trust::PROVISIONAL);       // must be ignored
        cache.store("net", other, 3600, Trust::CONTESTED);         // must be ignored
        string zone; Trust t = Trust::CONTESTED;
        vector<unique_ptr<DNSServer> > got = cache.closest("x.com", zone, t);
        CHECK(got.size() == 1 && got[0]->getName() == "good"); CHECK(t == Trust::CONFIRMED);
        CHECK(cache.size() == 1);
        cache.store("org", other, 3600, Trust::PROVISIONAL);       // provisional entries live only 30 s
        clk.advance(31);
        CHECK(cache.closest("y.org", zone, t).empty());
    }

    cout << "8. public-suffix-aware blast radius: co.uk is registry-level, example.co.uk is an ordinary registrant\n";
    {
        CHECK(AdmissionPolicy::effectiveDepth("co.uk") == 1);
        CHECK(AdmissionPolicy::requiredQuorum("co.uk") == 3);
        CHECK(AdmissionPolicy::requiredQuorum("example.co.uk") == 2);
        CHECK(AdmissionPolicy::requiredQuorum("sub.example.co.uk") == 1);
        CHECK(AdmissionPolicy::requiredQuorum("example.com") == 2);          // unchanged for single-label suffixes
        { ofstream f("psl_test.dat"); f << "// comment\ngithub.io\n*.ck\n!www.ck\ncom\n"; }
        CHECK(AdmissionPolicy::loadPublicSuffixList("psl_test.dat") == 2);   // wildcard and exception rules are skipped
        remove("psl_test.dat");
        CHECK(AdmissionPolicy::requiredQuorum("github.io") == 3);            // a private suffix governs many tenants
        CHECK(AdmissionPolicy::requiredQuorum("user.github.io") == 2);
    }

    // Hierarchy where .com delegates example.com, other.com and third.com, each to one honest authoritative server
    struct Multi {
        static void build(FakeNet& net, shared_ptr<int> forgeFirstCall) {
            for (int i = 1; i <= 3; ++i)
                net.hosts["10.0.0." + toStr(i)] = [](const string& d, uint16_t) {
                    if (endsWith(d, "com")) return referral3("com", "gtld.net");
                    DNSResponse nx; nx.isResponse = true; nx.rcode = 3; return nx; };
            for (int i = 1; i <= 3; ++i) {
                bool first = (i == 1);
                net.hosts["10.1.0." + toStr(i)] = [first, forgeFirstCall](const string& d, uint16_t) {
                    if (first && forgeFirstCall && (*forgeFirstCall)++ == 0) return referral("example.com", "ns.evil.com", "6.6.6.6");
                    const char* zones[] = {"example.com", "other.com", "third.com"};
                    for (int z = 0; z < 3; ++z)
                        if (endsWith(d, zones[z])) return referral(zones[z], string("ns1.") + zones[z], "10.2.0.1");
                    DNSResponse nx; nx.isResponse = true; nx.rcode = 3; return nx; };
            }
            net.hosts["10.2.0.1"] = [](const string& d, uint16_t) { return answer(d, "93.184.216.34"); };
        }
    };

    cout << "9. a conflict raises the quorum for its parent zone for a while, then it decays\n";
    {
        FakeNet net; Multi::build(net, make_shared<int>(0));        // 10.1.0.1 forges exactly once, then behaves
        auto r = makeResolver(net, clock);
        CHECK(r->effectiveQuorum("other.com", "com") == 2);
        ResolveResult a = r->resolve("www.example.com", TYPE_A);
        CHECK(!a.success); CHECK(r->escalations() == 1);
        CHECK(r->effectiveQuorum("other.com", "com") == 3);          // .com's referrals now need one more server
        CHECK(r->effectiveQuorum("other.com", "") == 2);             // other parent zones are unaffected
        ResolveResult b = r->resolve("www.other.com", TYPE_A);
        CHECK(b.success); CHECK(probes(b) == 2);                     // quorum 3 instead of 2: one more server is asked
        CHECK(b.trust == "CONFIRMED");                               // all three agree now, so no loss of availability
        clock->advance(301);                                         // escalation window is over
        CHECK(r->effectiveQuorum("third.com", "com") == 2);
        ResolveResult c = r->resolve("www.third.com", TYPE_A);
        CHECK(c.success); CHECK(c.trust == "CONFIRMED"); CHECK(probes(c) == 1);
    }

    cout << "10. provisional delegation earns more evidence on use and is promoted, without outliving its own TTL\n";
    {
        FakeNet net; buildHonest(net);
        net.hosts.erase("10.1.0.2"); net.hosts.erase("10.1.0.3");
        auto r = makeResolver(net, clock);
        ResolveResult a = r->resolve("www.example.com", TYPE_A);
        CHECK(a.success); CHECK(a.trust == "PROVISIONAL");
        net.hosts["10.1.0.2"] = net.hosts["10.1.0.1"]; net.hosts["10.1.0.3"] = net.hosts["10.1.0.1"];   // siblings come back
        clock->advance(10);                                          // still inside the 30 s provisional lifetime
        ResolveResult b = r->resolve("zzz.example.com", TYPE_A);
        CHECK(b.success); CHECK(b.trust == "CONFIRMED"); CHECK(r->promotions() == 1);
        CHECK(probes(b) == 1); CHECK(b.shortcut == "example.com");
        clock->advance(60);                                          // a provisional entry would be gone by now
        ResolveResult c = r->resolve("yyy.example.com", TYPE_A);
        CHECK(c.success); CHECK(c.shortcut == "example.com"); CHECK(probes(c) == 0);
        clock->advance(3600);                                        // lifetime is counted from first receipt, not from promotion
        ResolveResult d = r->resolve("new.example.com", TYPE_A);
        CHECK(d.success); CHECK(d.shortcut != "example.com");
    }

    cout << "11. a sibling that contradicts a provisional delegation evicts it\n";
    {
        FakeNet net; buildHonest(net);
        net.hosts.erase("10.1.0.2"); net.hosts.erase("10.1.0.3");
        auto r = makeResolver(net, clock);
        ResolveResult a = r->resolve("www.example.com", TYPE_A);
        CHECK(a.success); CHECK(a.trust == "PROVISIONAL");
        net.hosts["10.1.0.2"] = [](const string&, uint16_t) { return referral("example.com", "ns.evil.com", "6.6.6.6"); };
        net.hosts["6.6.6.6"] = [](const string& d, uint16_t) { return answer(d, "6.6.6.6"); };
        clock->advance(5);
        ResolveResult b = r->resolve("zzz.example.com", TYPE_A);
        CHECK(!b.success); CHECK(r->contestedReferrals() >= 1); CHECK(r->promotions() == 0);
        CHECK(net.hits["6.6.6.6"] == 0);
        CHECK(r->escalations() >= 1);
    }

    cout << "12. promotion does not run when upstream is unreachable\n";
    {
        FakeNet net; buildHonest(net);
        net.hosts.erase("10.1.0.2"); net.hosts.erase("10.1.0.3");
        auto r = makeResolver(net, clock);
        r->resolve("www.example.com", TYPE_A);
        r->setOutage(true);
        clock->advance(5);
        ResolveResult b = r->resolve("zzz.example.com", TYPE_A);
        CHECK(r->promotions() == 0); CHECK(!b.success || b.trust != "CONFIRMED");
    }

    cout << "13. generic RingBuffer & StatsAccumulator templates (new/delete, copy ctor, assignment)\n";
    {
        RingBuffer<int> buf(3);
        buf.push(10); buf.push(20); buf.push(30); buf.push(40);
        RingBuffer<int> copyBuf(buf);
        RingBuffer<int> assignBuf(2);
        assignBuf = copyBuf;
        vector<int> items = assignBuf.items();
        CHECK(items.size() == 3 && items[0] == 20 && items[1] == 30 && items[2] == 40);

        StatsAccumulator<double> stats;
        stats.add(10.0); stats.add(20.0); stats.add(30.0);
        CHECK(stats.count() == 3 && stats.mean() == 20.0 && stats.minVal() == 10.0 && stats.maxVal() == 30.0);
    }

    cout << "14. FileManager sequential I/O, seekg/tellg, binary counter & error handling\n";
    {
        FileManager fm("test_hist.log", "test_stats.bin");
        fm.clearQueryLog();
        fm.appendQueryLog("2026-11-28 00:00:00", "vit.edu", "A", "MISS", 42.5);
        fm.appendQueryLog("2026-11-28 00:00:01", "google.com", "A", "HIT", 0.4);
        CHECK(fm.fileSize("test_hist.log") > 0);
        vector<string> tail = fm.readLastLogs(1);
        CHECK(tail.size() == 1 && tail[0].find("google.com") != string::npos);
        CHECK(fm.incrementPersistentCounter() >= 1);
        CHECK(fm.exportReport("test_export.csv", "a,b\n1,2\n"));
        bool threw = false;
        try { fm.exportReport("/nonexistent_dir_xyz/bad.csv", "x"); }
        catch (const FileIOException&) { threw = true; }
        CHECK(threw);
        remove("test_hist.log"); remove("test_stats.bin"); remove("test_export.csv");
    }

    cout << "15. DNSRecord OOP features, BalancedAdaptivePolicy & resolve() overloads\n";
    {
        size_t before = DNSRecord::totalCreated();
        DNSRecord r1("vit.edu", TYPE_A, "13.204.111.14", 60);
        DNSRecord r2(r1);
        r2.setTTL(120);
        CHECK(r1 == r2 && r2.getTTL() == 120);
        CHECK(DNSRecord::totalCreated() >= before + 2);
        CHECK(r1.toJson().find("\"name\":\"vit.edu\"") != string::npos);

        FakeNet net; buildHonest(net);
        auto r = makeResolver(net, clock);
        r->setPolicyByKey("balanced");
        CHECK(r->policy().key() == "balanced");
        ResolveResult res1 = r->resolve("www.example.com");
        ResolveResult res2 = r->resolve("www.example.com", "A");
        CHECK(res1.success && res2.success && res2.cacheStatus == "HIT");
    }

    cout << "16. reverse lookup (PTR): name building, record type and resolution\n";
    {
        string name;
        CHECK(DNSResolver::reverseName("8.8.4.4", name) && name == "4.4.8.8.in-addr.arpa");
        CHECK(!DNSResolver::reverseName("8.8.4", name));
        CHECK(!DNSResolver::reverseName("300.1.1.1", name));
        CHECK(!DNSResolver::reverseName("google.com", name));
        uint16_t t = 0;
        CHECK(DNSRecord::stringToType("ptr", t) && t == TYPE_PTR && DNSRecord::typeToString(TYPE_PTR) == "PTR");

        // PTR rdata is a domain name: hand-built reply for 4.4.8.8.in-addr.arpa -> dns.google
        vector<uint8_t> pkt = {0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0};
        const char* labels[] = {"4", "4", "8", "8", "in-addr", "arpa"};
        for (int i = 0; i < 6; ++i) { pkt.push_back(static_cast<uint8_t>(strlen(labels[i]))); for (const char* c = labels[i]; *c; ++c) pkt.push_back(static_cast<uint8_t>(*c)); }
        pkt.push_back(0); pkt.push_back(0); pkt.push_back(12); pkt.push_back(0); pkt.push_back(1);
        pkt.push_back(0xC0); pkt.push_back(12);                        // answer name: pointer to the question
        pkt.push_back(0); pkt.push_back(12); pkt.push_back(0); pkt.push_back(1);
        pkt.push_back(0); pkt.push_back(0); pkt.push_back(0x0E); pkt.push_back(0x10);   // TTL 3600
        pkt.push_back(0); pkt.push_back(12);                           // rdlength: 3+"dns"... 1+3+1+6+1 = 12
        pkt.push_back(3); pkt.push_back('d'); pkt.push_back('n'); pkt.push_back('s');
        pkt.push_back(6); for (const char* c = "google"; *c; ++c) pkt.push_back(static_cast<uint8_t>(*c));
        pkt.push_back(0);
        DNSResponse parsed = DNSPacket::parse(pkt);
        CHECK(parsed.answers.size() == 1 && parsed.answers[0].getType() == TYPE_PTR);
        CHECK(parsed.answers[0].getValue() == "dns.google" && parsed.answers[0].getTTL() == 3600);

        FakeNet net;
        for (int i = 1; i <= 3; ++i)
            net.hosts["10.0.0." + toStr(i)] = [](const string& d, uint16_t) {
                DNSResponse r; r.isResponse = true;
                r.answers.push_back(DNSRecord(d, TYPE_PTR, "dns.google", 300));
                return r; };
        auto r = makeResolver(net, clock);
        ResolveResult a = r->resolveReverse("8.8.4.4");
        CHECK(a.success && a.records.size() == 1 && a.records[0].getValue() == "dns.google");
        CHECK(a.domain == "4.4.8.8.in-addr.arpa");
        CHECK(!r->resolveReverse("not-an-ip").success);
    }

    cout << (failures ? "\nFAILED: " + toStr(failures) + " check(s)\n" : "\nAll checks passed.\n");
    return failures ? 1 : 0;
}
