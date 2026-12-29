#pragma once
#include "servers/DNSServer.h"

// Stage 3: holds the real records of a domain
class AuthoritativeServer : public DNSServer {
public:
    AuthoritativeServer(string name, string ip, string zone);

    string role() const override { return "Authoritative Server"; }
    // Deeper delegations (for example co.uk) lead to another authoritative server
    unique_ptr<DNSServer> nextStage(const string& name, const string& ip, const string& zone) const override;
    unique_ptr<DNSServer> clone() const override { return make_unique<AuthoritativeServer>(*this); }
};
