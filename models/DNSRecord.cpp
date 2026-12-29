#include "models/DNSRecord.h"
#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>

size_t DNSRecord::activeInstances_ = 0;
size_t DNSRecord::totalCreated_ = 0;

DNSRecord::DNSRecord(string name, uint16_t type, string value, uint32_t ttl)
    : name_(name), type_(type), value_(value), ttl_(ttl) {
    ++activeInstances_;
    ++totalCreated_;
}

DNSRecord::DNSRecord(const DNSRecord& other)
    : name_(other.name_), type_(other.type_), value_(other.value_), ttl_(other.ttl_) {
    ++activeInstances_;
    ++totalCreated_;
}

DNSRecord& DNSRecord::operator=(const DNSRecord& other) {
    if (this == &other) return *this;
    this->name_ = other.name_;
    this->type_ = other.type_;
    this->value_ = other.value_;
    this->ttl_ = other.ttl_;
    return *this;
}

DNSRecord::~DNSRecord() {
    if (activeInstances_ > 0) --activeInstances_;
}

void DNSRecord::print(ostream& out) const {
    out << "  " << left << setw(31) << (name_ + " ") << setw(7) << typeName()
        << setw(43) << (value_ + " ") << "TTL " << ttl_ << "s";
}

void DNSRecord::print() const {
    print(cout);
    cout << "\n";
}

string DNSRecord::toJson() const {
    auto esc = [](const string& s) {
        string out;
        for (size_t i = 0; i < s.size(); ++i) {
            unsigned char c = s[i];
            if (c == '"') out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else out += (c < 0x20) ? ' ' : static_cast<char>(c);
        }
        return out;
    };
    ostringstream out;
    out << "{\"name\":\"" << esc(name_) << "\",\"type\":\"" << typeName()
        << "\",\"value\":\"" << esc(value_) << "\",\"ttl\":" << ttl_ << "}";
    return out.str();
}

bool DNSRecord::operator==(const DNSRecord& other) const {
    return name_ == other.name_ && type_ == other.type_ && value_ == other.value_;
}

string DNSRecord::typeToString(uint16_t type) {
    switch (type) {
        case TYPE_A:     return "A";
        case TYPE_NS:    return "NS";
        case TYPE_CNAME: return "CNAME";
        case TYPE_SOA:   return "SOA";
        case TYPE_PTR:   return "PTR";
        case TYPE_MX:    return "MX";
        case TYPE_TXT:   return "TXT";
        case TYPE_AAAA:  return "AAAA";
        default:         return "TYPE" + toStr(type);
    }
}

bool DNSRecord::stringToType(const string& text, uint16_t& type) {
    string upper = text;
    transform(upper.begin(), upper.end(), upper.begin(), ::toupper);
    if (upper == "A")          type = TYPE_A;
    else if (upper == "AAAA")  type = TYPE_AAAA;
    else if (upper == "CNAME") type = TYPE_CNAME;
    else if (upper == "MX")    type = TYPE_MX;
    else if (upper == "NS")    type = TYPE_NS;
    else if (upper == "PTR")   type = TYPE_PTR;
    else if (upper == "TXT")   type = TYPE_TXT;
    else return false;
    return true;
}

ostream& operator<<(ostream& out, const DNSRecord& r) {
    r.print(out);
    return out;
}
