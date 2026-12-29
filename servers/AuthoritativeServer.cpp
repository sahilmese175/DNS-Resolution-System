#include "servers/AuthoritativeServer.h"

// Unit 4 (Constructors in Derived Classes): explicitly invokes base DNSServer constructor
AuthoritativeServer::AuthoritativeServer(string name, string ip, string zone)
    : DNSServer(move(name), move(ip), move(zone)) {}

unique_ptr<DNSServer> AuthoritativeServer::nextStage(const string& name, const string& ip, const string& zone) const {
    return make_unique<AuthoritativeServer>(name, ip, zone);
}
