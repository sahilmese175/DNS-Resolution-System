#pragma once
#include <cstdint>
#include <ostream>
#include <string>
using namespace std;

// Forward declaration (Unit 2) avoids circular header dependencies
struct DNSResponse;

// Unit 4 & Unit 6 (Interface Segregation & Dependency Inversion):
// Small, focused pure-abstract interfaces so components depend only on what they need.

class IPrintable {
public:
    virtual ~IPrintable() {}
    virtual void print(ostream& out) const = 0;
};

class ISerializable {
public:
    virtual ~ISerializable() {}
    virtual string toJson() const = 0;
};

class IResolutionObserver {
public:
    virtual ~IResolutionObserver() {}
    virtual void onTrace(int depth, const string& message) = 0;
};

class IReportExporter {
public:
    virtual ~IReportExporter() {}
    virtual bool exportReport(const string& path, const string& content) const = 0;
};

class IDNSTransport {
public:
    virtual ~IDNSTransport() {}
    virtual DNSResponse exchange(const string& ip, const string& qname, uint16_t type) const = 0;
};
