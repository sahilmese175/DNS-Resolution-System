#include "servers/RootServer.h"
#include "servers/TLDServer.h"

unique_ptr<DNSServer> RootServer::nextStage(const string& name, const string& ip, const string& zone) const {
    return make_unique<TLDServer>(name, ip, zone);
}

vector<unique_ptr<DNSServer>> RootServer::all() {
    // Unit 2 (Array of Objects): fixed array of 13 RootServer objects representing IANA roots
    static const size_t ROOT_COUNT = 13;
    static const RootServer rootPool[ROOT_COUNT] = {
        RootServer("a.root-servers.net", "198.41.0.4", ""),
        RootServer("b.root-servers.net", "170.247.170.2", ""),
        RootServer("c.root-servers.net", "192.33.4.12", ""),
        RootServer("d.root-servers.net", "199.7.91.13", ""),
        RootServer("e.root-servers.net", "192.203.230.10", ""),
        RootServer("f.root-servers.net", "192.5.5.241", ""),
        RootServer("g.root-servers.net", "192.112.36.4", ""),
        RootServer("h.root-servers.net", "198.97.190.53", ""),
        RootServer("i.root-servers.net", "192.36.148.17", ""),
        RootServer("j.root-servers.net", "192.58.128.30", ""),
        RootServer("k.root-servers.net", "193.0.14.129", ""),
        RootServer("l.root-servers.net", "199.7.83.42", ""),
        RootServer("m.root-servers.net", "202.12.27.33", "")
    };

    vector<unique_ptr<DNSServer>> list;
    list.reserve(ROOT_COUNT);
    for (size_t i = 0; i < ROOT_COUNT; ++i) list.push_back(rootPool[i].clone());
    return list;
}
