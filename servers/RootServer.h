#pragma once
#include <vector>
#include "servers/DNSServer.h"

// Stage 1: the 13 real root servers. They refer queries to the TLD servers.
class RootServer : public DNSServer {
public:
    using DNSServer::DNSServer;

    string role() const override { return "Root Server"; }
    unique_ptr<DNSServer> nextStage(const string& name, const string& ip, const string& zone) const override;
    unique_ptr<DNSServer> clone() const override { return make_unique<RootServer>(*this); }

    static vector<unique_ptr<DNSServer>> all();
};
