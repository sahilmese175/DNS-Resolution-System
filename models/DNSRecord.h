#pragma once
#include <cstdint>
#include <iostream>
#include <string>
#include "Interfaces.h"
#include "Templates.h"
using namespace std;

enum RecordType : uint16_t {
    TYPE_A = 1, TYPE_NS = 2, TYPE_CNAME = 5, TYPE_SOA = 6, TYPE_PTR = 12,
    TYPE_MX = 15, TYPE_TXT = 16, TYPE_AAAA = 28
};

// Unit 2, 3, 4: Demonstrates Multiple Inheritance (IPrintable, ISerializable),
// constructor with default arguments, copy constructor, destructor,
// static data members/methods, `this` pointer, method overloading, operator overloading, and friend function.
class DNSRecord : public IPrintable, public ISerializable {
    string name_;
    uint16_t type_;
    string value_;
    uint32_t ttl_;

    static size_t activeInstances_;
    static size_t totalCreated_;

public:
    // Parameterized constructor with default arguments (Unit 3)
    DNSRecord(string name = "", uint16_t type = TYPE_A, string value = "", uint32_t ttl = 60);
    // Copy constructor (Unit 3)
    DNSRecord(const DNSRecord& other);
    // Copy assignment using `this` (Unit 2)
    DNSRecord& operator=(const DNSRecord& other);
    // Destructor (Unit 3)
    ~DNSRecord() override;

    const string& getName() const { return name_; }
    uint16_t getType() const { return type_; }
    const string& getValue() const { return value_; }
    uint32_t getTTL() const { return ttl_; }
    DNSRecord& setTTL(uint32_t ttl) { this->ttl_ = ttl; return *this; }
    string typeName() const { return typeToString(type_); }

    // Method overloading (Unit 2) & overriding (Unit 4)
    void print(ostream& out) const override;
    void print() const;
    string toJson() const override;

    // Operator overloading (Unit 4 compile-time polymorphism)
    bool operator==(const DNSRecord& other) const;

    // Static methods accessing static data members (Unit 2)
    static size_t activeInstances() { return activeInstances_; }
    static size_t totalCreated() { return totalCreated_; }
    static string typeToString(uint16_t type);
    static bool stringToType(const string& text, uint16_t& type);

    // Friend function (Unit 2)
    friend ostream& operator<<(ostream& out, const DNSRecord& record);
};
