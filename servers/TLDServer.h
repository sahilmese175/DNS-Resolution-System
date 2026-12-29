#pragma once
#include "servers/DNSServer.h"

// Stage 2: knows the name servers of every domain under one TLD (for example .com)
class TLDServer : public DNSServer {
public:
    TLDServer(string name, string ip, string zone);

    string role() const override { return "TLD Server"; }
    unique_ptr<DNSServer> nextStage(const string& name, const string& ip, const string& zone) const override;
    unique_ptr<DNSServer> clone() const override { return make_unique<TLDServer>(*this); }
};
