#include "DNSPacket.h"
#include "Exceptions.h"
#include <algorithm>
#include <cctype>
#include <sstream>

namespace {

typedef vector<uint8_t> Buffer;

void bad() { throw DNSException("malformed DNS reply"); }

uint16_t get16(const Buffer& b, size_t pos) {
    if (pos + 2 > b.size()) bad();
    return static_cast<uint16_t>((b[pos] << 8) | b[pos + 1]);
}

uint32_t get32(const Buffer& b, size_t pos) {
    if (pos + 4 > b.size()) bad();
    return (uint32_t(b[pos]) << 24) | (uint32_t(b[pos + 1]) << 16) | (uint32_t(b[pos + 2]) << 8) | b[pos + 3];
}

void put16(Buffer& b, uint16_t value) {
    b.push_back(static_cast<uint8_t>(value >> 8));
    b.push_back(static_cast<uint8_t>(value & 0xFF));
}

// Reads a (possibly compressed) domain name and moves pos past it
string readName(const Buffer& b, size_t& pos, bool toLower) {
    string name;
    size_t p = pos, endPos = 0;
    bool jumped = false;
    int jumps = 0;
    while (true) {
        if (p >= b.size()) bad();
        uint8_t length = b[p];
        if (length == 0) { ++p; break; }
        if ((length & 0xC0) == 0xC0) {                     // compression pointer
            if (p + 1 >= b.size()) bad();
            if (!jumped) { endPos = p + 2; jumped = true; }
            if (++jumps > 20) bad();
            p = static_cast<size_t>(((length & 0x3F) << 8) | b[p + 1]);
            continue;
        }
        if (length & 0xC0) bad();
        ++p;
        if (p + length > b.size()) bad();
        if (!name.empty()) name += '.';
        name.append(reinterpret_cast<const char*>(&b[p]), length);
        p += length;
    }
    pos = jumped ? endPos : p;
    if (toLower) transform(name.begin(), name.end(), name.begin(), ::tolower);
    return name;
}

string ipv4(const uint8_t* a) {
    return toStr(int(a[0])) + "." + toStr(int(a[1])) + "." + toStr(int(a[2])) + "." + toStr(int(a[3]));
}

string ipv6(const uint8_t* a) {
    unsigned group[8];
    for (int i = 0; i < 8; ++i) group[i] = (a[2 * i] << 8) | a[2 * i + 1];

    int bestStart = -1, bestLength = 0;                    // longest run of zero groups becomes "::"
    for (int i = 0; i < 8;) {
        if (group[i] != 0) { ++i; continue; }
        int j = i;
        while (j < 8 && group[j] == 0) ++j;
        if (j - i > bestLength) { bestStart = i; bestLength = j - i; }
        i = j;
    }
    if (bestLength < 2) bestStart = -1;

    ostringstream out;
    out << hex;
    for (int i = 0; i < 8; ++i) {
        if (i == bestStart) { out << "::"; i += bestLength - 1; continue; }
        if (i > 0 && i != bestStart + bestLength) out << ':';
        out << group[i];
    }
    return out.str();
}

void readRecord(const Buffer& b, size_t& pos, vector<DNSRecord>& destination) {
    string name = readName(b, pos, true);
    uint16_t type = get16(b, pos);
    uint32_t ttl = get32(b, pos + 4);
    uint16_t length = get16(b, pos + 8);
    size_t start = pos + 10;
    if (start + length > b.size()) bad();
    pos = start + length;

    string value;
    size_t p = start;
    switch (type) {
        case 41:                                           // EDNS0 OPT pseudo-record, not real data
            return;
        case TYPE_A:
            if (length != 4) bad();
            value = ipv4(&b[start]);
            break;
        case TYPE_AAAA:
            if (length != 16) bad();
            value = ipv6(&b[start]);
            break;
        case TYPE_NS:
        case TYPE_CNAME:
        case TYPE_PTR:
            value = readName(b, p, true);
            break;
        case TYPE_MX:
            p = start + 2;
            value = toStr(get16(b, start)) + " " + readName(b, p, true);
            break;
        case TYPE_TXT:
            while (p < start + length) {
                size_t chunk = b[p++];
                if (p + chunk > start + length) bad();
                if (!value.empty()) value += ' ';
                value += '"' + string(reinterpret_cast<const char*>(&b[p]), chunk) + '"';
                p += chunk;
            }
            break;
        case TYPE_SOA: {
            value = readName(b, p, true);                  // primary name server
            readName(b, p, true);                          // responsible mailbox
            uint32_t minimum = get32(b, p + 16);           // negative-caching TTL (RFC 2308)
            ttl = min(ttl, minimum);                       // so the SOA's TTL is the time a negative answer may be cached
            break;
        }
        default:
            value = "(type " + toStr(type) + ")";
    }
    destination.push_back(DNSRecord(name, type, value, ttl));
}

}  // namespace

vector<uint8_t> DNSPacket::buildQuery(uint16_t id, const string& name, uint16_t type) {
    Buffer packet;
    put16(packet, id);
    put16(packet, 0x0000);      // standard query, recursion not requested (we resolve iteratively)
    put16(packet, 1);           // one question
    put16(packet, 0);
    put16(packet, 0);
    put16(packet, 1);           // one additional record (EDNS0)

    size_t start = 0;
    while (start <= name.size()) {                         // question name, label by label
        size_t dot = name.find('.', start);
        if (dot == string::npos) dot = name.size();
        packet.push_back(static_cast<uint8_t>(dot - start));
        packet.insert(packet.end(), name.begin() + start, name.begin() + dot);
        start = dot + 1;
    }
    packet.push_back(0);
    put16(packet, type);
    put16(packet, 1);           // class IN

    packet.push_back(0);        // EDNS0 OPT record: allows replies up to 1232 bytes
    put16(packet, 41);
    put16(packet, 1232);
    put16(packet, 0);
    put16(packet, 0);
    put16(packet, 0);
    return packet;
}

DNSResponse DNSPacket::parse(const vector<uint8_t>& b) {
    if (b.size() < 12) bad();
    DNSResponse r;
    r.id = get16(b, 0);
    uint16_t flags = get16(b, 2);
    r.isResponse = (flags & 0x8000) != 0;
    r.truncated = (flags & 0x0200) != 0;
    r.rcode = flags & 0x0F;
    if (r.truncated) return r;                             // the caller retries over TCP

    uint16_t questions = get16(b, 4), answers = get16(b, 6), authority = get16(b, 8), additional = get16(b, 10);
    size_t pos = 12;
    for (uint16_t i = 0; i < questions; ++i) {
        string question = readName(b, pos, false);         // keep the case: needed for 0x20 checking
        if (i == 0) r.question = question;
        pos += 4;
    }
    for (uint16_t i = 0; i < answers; ++i)    readRecord(b, pos, r.answers);
    for (uint16_t i = 0; i < authority; ++i)  readRecord(b, pos, r.authority);
    for (uint16_t i = 0; i < additional; ++i) readRecord(b, pos, r.additional);
    return r;
}
