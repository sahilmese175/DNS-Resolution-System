#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "models/DNSRecord.h"
using namespace std;

struct DNSResponse {
    uint16_t id = 0;
    uint8_t rcode = 0;              // 0 = OK, 3 = NXDOMAIN
    bool isResponse = false;
    bool truncated = false;
    string question;                // question name exactly as the server echoed it (case kept)
    vector<DNSRecord> answers, authority, additional;
};

// Builds and reads real DNS messages (RFC 1035 wire format)
class DNSPacket {
public:
    static vector<uint8_t> buildQuery(uint16_t id, const string& name, uint16_t type);
    static DNSResponse parse(const vector<uint8_t>& buffer);
};
