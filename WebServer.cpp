#include "WebServer.h"
#include "Exceptions.h"
#include "Platform.h"
#include "PolicyLab.h"
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace {

const char* JSON_TYPE = "application/json; charset=utf-8";
const char* HTML_TYPE = "text/html; charset=utf-8";
const char* TEXT_TYPE = "text/plain; charset=utf-8";
const char* CSV_TYPE  = "text/csv; charset=utf-8";

string jsonEscape(const string& s) {
    string out;
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = s[i];
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else out += (c < 0x20) ? ' ' : static_cast<char>(c);
    }
    return out;
}

string csvEscape(const string& s) {
    string out = "\"";
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '"') out += "\"\"";
        else out += s[i];
    }
    out += '"';
    return out;
}

int hexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

string urlDecode(const string& s) {
    string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') {
            out += ' ';
        } else if (s[i] == '%' && i + 2 < s.size() && hexValue(s[i + 1]) >= 0 && hexValue(s[i + 2]) >= 0) {
            out += static_cast<char>(hexValue(s[i + 1]) * 16 + hexValue(s[i + 2]));
            i += 2;
        } else {
            out += s[i];
        }
    }
    return out;
}

string getParam(const string& query, const string& name) {
    size_t pos = 0;
    while (pos <= query.size()) {
        size_t amp = query.find('&', pos);
        if (amp == string::npos) amp = query.size();
        string pair = query.substr(pos, amp - pos);
        size_t eq = pair.find('=');
        if (eq != string::npos && pair.substr(0, eq) == name) return urlDecode(pair.substr(eq + 1));
        pos = amp + 1;
    }
    return "";
}

bool readFile(const string& path, string& out) {
    ifstream file(path.c_str(), ios::binary);
    if (!file) return false;
    ostringstream content;
    content << file.rdbuf();
    out = content.str();
    return true;
}

string httpResponse(int status, const string& type, const string& body, const string& extraHeaders = "") {
    string text = status == 200 ? "200 OK"
                : status == 400 ? "400 Bad Request"
                : status == 404 ? "404 Not Found"
                : "405 Method Not Allowed";
    return "HTTP/1.1 " + text + "\r\nContent-Type: " + type + "\r\nContent-Length: " + toStr(body.size()) +
           "\r\nCache-Control: no-store\r\n" + extraHeaders + "Connection: close\r\n\r\n" + body;
}

void sendAll(sock_t s, const string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        int n = static_cast<int>(send(s, data.data() + sent, static_cast<int>(data.size() - sent), 0));
        if (n <= 0) return;
        sent += n;
    }
}

string errorJson(const string& message) {
    return "{\"ok\":false,\"error\":\"" + jsonEscape(message) + "\",\"records\":[],\"hops\":[],\"trace\":[]}";
}

string resultJson(const ResolveResult& r, uint16_t type, const string& policyName, const string& policyKey) {
    ostringstream out;
    out << "{\"ok\":" << (r.success ? "true" : "false")
        << ",\"domain\":\"" << jsonEscape(r.domain) << "\""
        << ",\"type\":\"" << DNSRecord::typeToString(type) << "\""
        << ",\"cache\":\"" << r.cacheStatus << "\""
        << ",\"shortcut\":\"" << jsonEscape(r.shortcut) << "\""
        << ",\"trust\":\"" << jsonEscape(r.trust) << "\""
        << ",\"policy\":\"" << jsonEscape(policyName) << "\""
        << ",\"policyKey\":\"" << jsonEscape(policyKey) << "\""
        << ",\"ms\":" << fixed << setprecision(1) << r.ms
        << ",\"error\":\"" << jsonEscape(r.error) << "\",\"records\":[";
    for (size_t i = 0; i < r.records.size(); ++i) {
        out << (i ? "," : "") << r.records[i].toJson();
    }
    out << "],\"hops\":[";
    for (size_t i = 0; i < r.hops.size(); ++i) {
        const Hop& h = r.hops[i];
        out << (i ? "," : "") << "{\"depth\":" << h.depth << ",\"role\":\"" << jsonEscape(h.role)
            << "\",\"name\":\"" << jsonEscape(h.name) << "\",\"ip\":\"" << jsonEscape(h.ip)
            << "\",\"corroboration\":" << (h.corroboration ? "true" : "false")
            << ",\"evidence\":\"" << jsonEscape(h.evidence) << "\"}";
    }
    out << "],\"trace\":[";
    for (size_t i = 0; i < r.trace.size(); ++i) {
        out << (i ? "," : "") << "\"" << jsonEscape(r.trace[i]) << "\"";
    }
    out << "]}";
    return out.str();
}

string labJson(const vector<PolicyReport>& reports, const string& source, size_t queries, bool outage) {
    ostringstream out;
    out << "{\"source\":\"" << jsonEscape(source) << "\",\"queries\":" << queries
        << ",\"outage\":" << (outage ? "true" : "false") << ",\"reports\":[";
    for (size_t i = 0; i < reports.size(); ++i) {
        const PolicyReport& r = reports[i];
        out << (i ? "," : "") << "{\"policy\":\"" << jsonEscape(r.policy) << "\",\"queries\":" << r.queries
            << ",\"answered\":" << r.answered << ",\"hitRatio\":" << fixed << setprecision(1) << r.hitRatio
            << ",\"meanMs\":" << r.meanMs << ",\"medianMs\":" << r.medianMs << ",\"p95Ms\":" << r.p95Ms
            << ",\"upstream\":" << r.upstream << ",\"prefetches\":" << r.prefetches
            << ",\"staleServed\":" << r.staleServed << "}";
    }
    out << "]}";
    return out.str();
}

}  // namespace

string WebServer::handle(const string& method, const string& path, const string& query) {
    if (path == "/" || path == "/index.html") {
        string page;
        if (!readFile("web/index.html", page) && !readFile("index.html", page))
            return httpResponse(404, TEXT_TYPE, "index.html not found. Start dns.exe from the project folder.");
        return httpResponse(200, HTML_TYPE, page);
    }

    if (path == "/api/resolve") {
        string domain = getParam(query, "domain");
        string typeText = getParam(query, "type");
        uint16_t type = TYPE_A;
        if (domain.empty()) return httpResponse(200, JSON_TYPE, errorJson("Enter a website name first"));
        if (!typeText.empty() && !DNSRecord::stringToType(typeText, type))
            return httpResponse(200, JSON_TYPE, errorJson("Unsupported record type"));
        ResolveResult res = resolver_.resolve(domain, type);
        return httpResponse(200, JSON_TYPE,
                            resultJson(res, type, resolver_.policy().name(), resolver_.policy().key()));
    }

    if (path == "/api/reverse") {
        string ip = getParam(query, "ip");
        if (ip.empty()) return httpResponse(200, JSON_TYPE, errorJson("Enter an IPv4 address first"));
        ResolveResult res = resolver_.resolveReverse(ip);
        return httpResponse(200, JSON_TYPE,
                            resultJson(res, TYPE_PTR, resolver_.policy().name(), resolver_.policy().key()));
    }

    if (path == "/api/resolve_all") {
        string domain = getParam(query, "domain");
        if (domain.empty()) return httpResponse(200, JSON_TYPE, errorJson("Enter a website name first"));
        string norm = domain;
        if (!DNSResolver::normalizeDomain(norm))
            return httpResponse(200, JSON_TYPE, errorJson("Invalid domain name"));

        static const uint16_t ALL_TYPES[] = {TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_MX, TYPE_NS, TYPE_TXT};
        auto start = chrono::steady_clock::now();
        ostringstream out;
        out << "{\"ok\":true,\"domain\":\"" << jsonEscape(norm) << "\",\"results\":[";
        for (size_t i = 0; i < 6; ++i) {
            ResolveResult r = resolver_.resolve(norm, ALL_TYPES[i]);
            out << (i ? "," : "")
                << resultJson(r, ALL_TYPES[i], resolver_.policy().name(), resolver_.policy().key());
        }
        double totalMs = chrono::duration<double, milli>(chrono::steady_clock::now() - start).count();
        out << "],\"totalMs\":" << fixed << setprecision(1) << totalMs << "}";
        return httpResponse(200, JSON_TYPE, out.str());
    }

    if (path == "/api/cache") {
        ostringstream out;
        vector<DNSCache::CacheInfo> list = resolver_.cache().entries();
        out << "[";
        for (size_t i = 0; i < list.size(); ++i)
            out << (i ? "," : "") << "{\"domain\":\"" << jsonEscape(list[i].domain) << "\",\"type\":\""
                << DNSRecord::typeToString(list[i].type) << "\",\"records\":" << list[i].records
                << ",\"negative\":" << (list[i].negative ? "true" : "false")
                << ",\"remaining\":" << list[i].remaining << ",\"total\":" << list[i].total
                << ",\"preview\":\"" << jsonEscape(list[i].preview) << "\"}";
        out << "]";
        return httpResponse(200, JSON_TYPE, out.str());
    }

    if (path == "/api/delegations") {
        ostringstream out;
        vector<DelegationInfo> list = resolver_.delegations();
        out << "[";
        for (size_t i = 0; i < list.size(); ++i) {
            out << (i ? "," : "") << "{\"zone\":\"" << jsonEscape(list[i].zone)
                << "\",\"trust\":\"" << jsonEscape(list[i].trust)
                << "\",\"remaining\":" << list[i].remaining << ",\"servers\":[";
            for (size_t j = 0; j < list[i].servers.size(); ++j)
                out << (j ? "," : "") << "\"" << jsonEscape(list[i].servers[j]) << "\"";
            out << "]}";
        }
        out << "]";
        return httpResponse(200, JSON_TYPE, out.str());
    }

    if (path == "/api/stats") {
        DNSCache& cache = resolver_.cache();
        const vector<DNSResolver::QueryLog>& log = resolver_.queryLog();
        long long logBytes = fileManager_ ? fileManager_->fileSize(fileManager_->logPath()) : 0;
        unsigned long long persistentCount = fileManager_ ? fileManager_->readPersistentCounter() : 0;

        ostringstream out;
        out << "{\"entries\":" << cache.entries().size() << ",\"hits\":" << cache.hits()
            << ",\"misses\":" << cache.misses() << ",\"ratio\":" << fixed << setprecision(1) << cache.hitRatio()
            << ",\"delegations\":" << resolver_.delegationCount() << ",\"upstream\":" << resolver_.upstreamQueries()
            << ",\"forged\":" << resolver_.forgedRejected() << ",\"untrusted\":" << resolver_.untrustedIgnored()
            << ",\"confirmed\":" << resolver_.confirmedReferrals() << ",\"provisional\":" << resolver_.provisionalReferrals()
            << ",\"contested\":" << resolver_.contestedReferrals() << ",\"corroborations\":" << resolver_.corroborationQueries()
            << ",\"promotions\":" << resolver_.promotions() << ",\"escalations\":" << resolver_.escalations()
            << ",\"prefetches\":" << resolver_.prefetchCount() << ",\"staleServed\":" << resolver_.staleServed()
            << ",\"policy\":\"" << jsonEscape(resolver_.policy().name()) << "\""
            << ",\"policyKey\":\"" << jsonEscape(resolver_.policy().key()) << "\""
            << ",\"failClosed\":" << (resolver_.failClosed() ? "true" : "false")
            << ",\"oop\":{\"recordActive\":" << DNSRecord::activeInstances()
            << ",\"recordTotal\":" << DNSRecord::totalCreated()
            << ",\"serverQueries\":" << DNSServer::totalQueriesExecuted()
            << ",\"persistentCounter\":" << persistentCount
            << ",\"logBytes\":" << logBytes << "}"
            << ",\"log\":[";
        for (size_t i = 0; i < log.size(); ++i)
            out << (i ? "," : "") << "{\"domain\":\"" << jsonEscape(log[i].domain) << "\",\"type\":\""
                << log[i].type << "\",\"status\":\"" << log[i].status << "\",\"ms\":" << log[i].ms << "}";
        out << "]}";
        return httpResponse(200, JSON_TYPE, out.str());
    }

    if (path == "/api/policy") {
        if (method != "POST") return httpResponse(405, TEXT_TYPE, "Use POST");
        string key = getParam(query, "key");
        string fc = getParam(query, "failClosed");
        if (!key.empty()) resolver_.setPolicyByKey(key);
        if (fc == "0" || fc == "false") resolver_.setFailClosed(false);
        else if (fc == "1" || fc == "true") resolver_.setFailClosed(true);
        return httpResponse(200, JSON_TYPE,
                            "{\"ok\":true,\"policy\":\"" + jsonEscape(resolver_.policy().name()) +
                            "\",\"policyKey\":\"" + jsonEscape(resolver_.policy().key()) +
                            "\",\"failClosed\":" + (resolver_.failClosed() ? "true" : "false") + "}");
    }

    if (path == "/api/lab") {
        size_t queries = static_cast<size_t>(atoi(getParam(query, "queries").c_str()));
        if (queries < 20) queries = 20;
        if (queries > 500) queries = 500;
        bool outage = getParam(query, "outage") == "1";
        string source;
        vector<PolicyReport> reports = PolicyLab::run(queries, outage, source);
        return httpResponse(200, JSON_TYPE, labJson(reports, source, queries, outage));
    }

    if (path == "/api/history/file") {
        if (!fileManager_) {
            return httpResponse(200, JSON_TYPE, "{\"ok\":false,\"error\":\"FileManager not attached\",\"entries\":[]}");
        }
        vector<string> lines = fileManager_->readLastLogs(40);
        long long bytes = fileManager_->fileSize(fileManager_->logPath());
        unsigned long long totalEver = fileManager_->readPersistentCounter();
        ostringstream out;
        out << "{\"ok\":true,\"path\":\"" << jsonEscape(fileManager_->logPath())
            << "\",\"bytes\":" << bytes << ",\"persistentCounter\":" << totalEver << ",\"lines\":[";
        for (size_t i = 0; i < lines.size(); ++i) {
            out << (i ? "," : "") << "\"" << jsonEscape(lines[i]) << "\"";
        }
        out << "]}";
        return httpResponse(200, JSON_TYPE, out.str());
    }

    if (path == "/api/history/clear") {
        if (method != "POST") return httpResponse(405, TEXT_TYPE, "Use POST");
        if (fileManager_) {
            try {
                fileManager_->clearQueryLog();
            } catch (const FileIOException& e) {
                return httpResponse(200, JSON_TYPE, errorJson(e.what()));
            }
        }
        return httpResponse(200, JSON_TYPE, "{\"ok\":true}");
    }

    if (path == "/api/export") {
        string target = getParam(query, "target");
        string format = getParam(query, "format");
        if (target != "cache" && target != "history") target = "cache";
        if (format != "csv" && format != "json") format = "csv";

        ostringstream body;
        if (target == "cache") {
            vector<DNSCache::CacheInfo> list = resolver_.cache().entries();
            if (format == "csv") {
                body << "domain,type,records,negative,remaining_ttl_sec,preview\n";
                for (const auto& c : list) {
                    body << csvEscape(c.domain) << "," << DNSRecord::typeToString(c.type) << ","
                         << c.records << "," << (c.negative ? "true" : "false") << ","
                         << c.remaining << "," << csvEscape(c.preview) << "\n";
                }
            } else {
                body << "[";
                for (size_t i = 0; i < list.size(); ++i) {
                    const auto& c = list[i];
                    body << (i ? "," : "") << "{\"domain\":\"" << jsonEscape(c.domain)
                         << "\",\"type\":\"" << DNSRecord::typeToString(c.type)
                         << "\",\"records\":" << c.records
                         << ",\"negative\":" << (c.negative ? "true" : "false")
                         << ",\"remaining\":" << c.remaining
                         << ",\"preview\":\"" << jsonEscape(c.preview) << "\"}";
                }
                body << "]\n";
            }
        } else {
            const vector<DNSResolver::QueryLog>& log = resolver_.queryLog();
            if (format == "csv") {
                body << "domain,type,status,latency_ms\n";
                for (const auto& q : log) {
                    body << csvEscape(q.domain) << "," << csvEscape(q.type) << ","
                         << csvEscape(q.status) << "," << fixed << setprecision(1) << q.ms << "\n";
                }
            } else {
                body << "[";
                for (size_t i = 0; i < log.size(); ++i) {
                    const auto& q = log[i];
                    body << (i ? "," : "") << "{\"domain\":\"" << jsonEscape(q.domain)
                         << "\",\"type\":\"" << jsonEscape(q.type)
                         << "\",\"status\":\"" << jsonEscape(q.status)
                         << "\",\"ms\":" << fixed << setprecision(1) << q.ms << "}";
                }
                body << "]\n";
            }
        }

        string filename = "dns_export_" + target + "." + format;
        string content = body.str();
        if (fileManager_) {
            try {
                fileManager_->exportReport(filename, content);
            } catch (const FileIOException&) {}
        }
        string ctype = (format == "csv") ? CSV_TYPE : JSON_TYPE;
        return httpResponse(200, ctype, content, "Content-Disposition: attachment; filename=\"" + filename + "\"\r\n");
    }

    if (path == "/api/clear") {
        if (method != "POST") return httpResponse(405, TEXT_TYPE, "Use POST");
        resolver_.clearCache();
        return httpResponse(200, JSON_TYPE, "{\"ok\":true}");
    }

    return httpResponse(404, TEXT_TYPE, "Not found");
}

void WebServer::run() {
    initNetwork();
    Socket listener(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (listener.s == INVALID_SOCK) throw NetworkException("cannot create socket");
    int yes = 1;
    setsockopt(listener.s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof yes);

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<unsigned short>(port_));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);      // reachable from this computer only

    if (::bind(listener.s, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0)
        throw NetworkException("cannot start web UI: port " + toStr(port_) + " is already in use");
    if (listen(listener.s, 16) != 0) throw NetworkException("cannot listen on port " + toStr(port_));

    string url = "http://localhost:" + toStr(port_);
    cout << "Web UI running at " << url << "  (press Ctrl+C to stop)" << endl;
#ifdef _WIN32
    system(("start \"\" " + url).c_str());
#endif

    while (true) {
        sock_t handle = accept(listener.s, nullptr, nullptr);
        if (handle == INVALID_SOCK) continue;
        Socket client(handle);
        setTimeouts(handle, 1000);

        string request;
        char buffer[2048];
        while (request.find("\r\n\r\n") == string::npos && request.size() < 8192) {
            int n = static_cast<int>(recv(handle, buffer, sizeof buffer, 0));
            if (n <= 0) break;
            request.append(buffer, n);
        }
        size_t lineEnd = request.find("\r\n");
        if (lineEnd == string::npos) continue;

        istringstream line(request.substr(0, lineEnd));
        string method, target;
        line >> method >> target;
        size_t q = target.find('?');
        string path = target.substr(0, q);
        string query = (q == string::npos) ? "" : target.substr(q + 1);
        sendAll(handle, this->handle(method, path, query));
    }
}
