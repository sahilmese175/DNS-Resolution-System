#include "servers/DNSServer.h"
#include "Exceptions.h"
#include "Platform.h"
#include <cctype>
#include <chrono>
#include <random>

namespace {

const int TIMEOUT_MS = 3000;

unsigned processId() {
#ifdef _WIN32
    return GetCurrentProcessId();
#else
    return getpid();
#endif
}

// Random numbers for query IDs and name casing, seeded from several sources
mt19937_64& randomEngine() {
    static mt19937_64 engine = [] {
        int local = 0;
        seed_seq seeds{static_cast<unsigned>(random_device()()),
                       static_cast<unsigned>(chrono::high_resolution_clock::now().time_since_epoch().count()),
                       static_cast<unsigned>(reinterpret_cast<size_t>(&local)),
                       processId()};
        return mt19937_64(seeds);
    }();
    return engine;
}

uint16_t randomId() {
    return static_cast<uint16_t>(randomEngine()() & 0xFFFF);
}

// 0x20 encoding: randomise upper/lower case of the name; a genuine server echoes it back unchanged
string randomCase(string name) {
    for (size_t i = 0; i < name.size(); ++i)
        if (isalpha(static_cast<unsigned char>(name[i])) && (randomEngine()() & 1))
            name[i] = static_cast<char>(toupper(static_cast<unsigned char>(name[i])));
    return name;
}

bool sameIgnoringCase(const string& a, const string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (tolower(static_cast<unsigned char>(a[i])) != tolower(static_cast<unsigned char>(b[i]))) return false;
    return true;
}

sockaddr_in makeAddress(const string& ip) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(53);
    unsigned long parsed = inet_addr(ip.c_str());
    if (parsed == INADDR_NONE) throw DNSException("invalid server address " + ip);
    address.sin_addr.s_addr = parsed;
    return address;
}

vector<uint8_t> exchangeUDP(const string& ip, const vector<uint8_t>& query) {
    initNetwork();
    Socket sock(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (sock.s == INVALID_SOCK) throw NetworkException("cannot create socket");
    setTimeouts(sock.s, TIMEOUT_MS);

    sockaddr_in address = makeAddress(ip);
    // connect() makes the operating system drop replies that come from any other address
    if (connect(sock.s, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0)
        throw NetworkException("cannot reach server");
    if (send(sock.s, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()), 0) < 0)
        throw NetworkException("send failed");

    vector<uint8_t> reply(4096);
    int received = recv(sock.s, reinterpret_cast<char*>(reply.data()), static_cast<int>(reply.size()), 0);
    if (received <= 0) throw TimeoutException("no reply (timeout)");
    reply.resize(received);
    return reply;
}

void receiveAll(sock_t s, uint8_t* destination, size_t length) {
    size_t got = 0;
    while (got < length) {
        int n = recv(s, reinterpret_cast<char*>(destination + got), static_cast<int>(length - got), 0);
        if (n <= 0) throw NetworkException("TCP read failed");
        got += n;
    }
}

// Used when a UDP reply was cut off (truncated)
vector<uint8_t> exchangeTCP(const string& ip, const vector<uint8_t>& query) {
    initNetwork();
    Socket sock(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (sock.s == INVALID_SOCK) throw NetworkException("cannot create socket");
    setTimeouts(sock.s, TIMEOUT_MS);

    sockaddr_in address = makeAddress(ip);
    if (connect(sock.s, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0)
        throw NetworkException("TCP connect failed");

    vector<uint8_t> framed;                                // TCP messages start with a 2-byte length
    framed.push_back(static_cast<uint8_t>(query.size() >> 8));
    framed.push_back(static_cast<uint8_t>(query.size() & 0xFF));
    framed.insert(framed.end(), query.begin(), query.end());
    if (send(sock.s, reinterpret_cast<const char*>(framed.data()), static_cast<int>(framed.size()), 0) < 0)
        throw NetworkException("TCP send failed");

    uint8_t lengthBytes[2];
    receiveAll(sock.s, lengthBytes, 2);
    vector<uint8_t> reply((lengthBytes[0] << 8) | lengthBytes[1]);
    receiveAll(sock.s, reply.data(), reply.size());
    return reply;
}

}  // namespace

size_t DNSServer::totalQueriesExecuted_ = 0;
const SocketDNSTransport DNSServer::defaultTransport_;

DNSResponse SocketDNSTransport::exchange(const string& ip, const string& qname, uint16_t type) const {
    uint16_t id = randomId();
    vector<uint8_t> query = DNSPacket::buildQuery(id, qname, type);

    DNSResponse reply = DNSPacket::parse(exchangeUDP(ip, query));
    if (reply.truncated) reply = DNSPacket::parse(exchangeTCP(ip, query));

    if (!reply.isResponse || reply.id != id)
        throw SecurityException("reply has the wrong ID (possible forged reply)");
    return reply;
}

DNSServer::DNSServer(string name, string ip, string zone, const IDNSTransport* transport)
    : name_(name), ip_(ip), zone_(zone), transport_(transport ? transport : &defaultTransport_) {}

// One question/answer exchange with a fresh random ID
DNSResponse DNSServer::ask(const string& name, uint16_t type) const {
    ++totalQueriesExecuted_;
    return transport_->exchange(ip_, name, type);
}

DNSResponse DNSServer::query(const string& domain, uint16_t type) const {
    string sent = randomCase(domain);
    DNSResponse reply = ask(sent, type);
    if (reply.question == sent && reply.rcode != 1 && reply.rcode != 5) return reply;

    if (reply.rcode != 1 && reply.rcode != 5 && !sameIgnoringCase(reply.question, domain))
        throw SecurityException("reply does not match our question");

    // The server does not preserve upper/lower case (or rejected 0x20 casing), so retry plain lowercase
    reply = ask(domain, type);
    if (!sameIgnoringCase(reply.question, domain))
        throw SecurityException("reply does not match our question");
    return reply;
}
