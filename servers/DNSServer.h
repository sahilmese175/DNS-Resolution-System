#pragma once
#include <memory>
#include <string>
#include "DNSPacket.h"
#include "Interfaces.h"
using namespace std;

// Concrete UDP/TCP socket transport implementing IDNSTransport (Unit 6 Dependency Inversion)
class SocketDNSTransport : public IDNSTransport {
public:
    DNSResponse exchange(const string& ip, const string& qname, uint16_t type) const override;
};

// Abstract base class for every stage of the DNS hierarchy (Unit 4 Abstraction & Polymorphism)
class DNSServer {
protected:
    string name_;
    string ip_;
    string zone_;      // the zone this server answers for ("" = the root)
    const IDNSTransport* transport_;

    static size_t totalQueriesExecuted_;
    static const SocketDNSTransport defaultTransport_;

    DNSResponse ask(const string& name, uint16_t type) const;

public:
    DNSServer(string name = "", string ip = "", string zone = "",
              const IDNSTransport* transport = &defaultTransport_);
    virtual ~DNSServer() {}

    virtual string role() const = 0;
    virtual unique_ptr<DNSServer> nextStage(const string& name, const string& ip, const string& zone) const = 0;
    virtual unique_ptr<DNSServer> clone() const = 0;       // virtual copy, used by the delegation cache

    const string& getName() const { return name_; }
    const string& getIP() const { return ip_; }
    const string& getZone() const { return zone_; }
    string describe() const { return role() + " " + name_ + " (" + ip_ + ")"; }

    static size_t totalQueriesExecuted() { return totalQueriesExecuted_; }

    // Sends a real DNS query. Throws a DNSException (or a subclass) on failure.
    virtual DNSResponse query(const string& domain, uint16_t type) const;
};
