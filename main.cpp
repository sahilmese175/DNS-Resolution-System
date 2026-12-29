#include <cstdlib>
#include <exception>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include "DNSResolver.h"
#include "Exceptions.h"
#include "FileManager.h"
#include "PolicyLab.h"
#include "WebServer.h"
using namespace std;

// Unit 6 (Uncaught Exception handler)
static void onUncaughtException() {
    cerr << "\n[Fatal] Uncaught C++ exception terminated the application.\n";
    abort();
}

void resolveInput(DNSResolver& resolver, const string& line) {
    string domain, typeText;
    istringstream input(line);
    input >> domain >> typeText;
    if (domain.empty()) {
        cout << "No domain entered.\n";
        return;
    }

    ResolveResult result = typeText.empty()
        ? resolver.resolve(domain)
        : resolver.resolve(domain, typeText);

    if (!result.success) {
        cout << "\nResolution failed: " << result.error << "\n";
        return;
    }
    cout << "\nResult:\n";
    for (const DNSRecord& record : result.records) cout << record << "\n";
    cout << "\nResolved in " << fixed << setprecision(1) << result.ms << " ms (cache " << result.cacheStatus << ")\n";
}

// Reverse lookup (PTR): asks "who owns this IP address?"
void reverseLookup(DNSResolver& resolver) {
    cout << "Enter IPv4 address (e.g. 8.8.8.8 or 1.1.1.1): ";
    string ip;
    getline(cin, ip);
    ResolveResult result = resolver.resolveReverse(ip);
    if (!result.success) {
        cout << "\nReverse lookup failed: " << result.error << "\n";
        return;
    }
    cout << "\nResult:\n";
    for (const DNSRecord& record : result.records) cout << record << "\n";
    cout << "\nResolved in " << fixed << setprecision(1) << result.ms << " ms (cache " << result.cacheStatus << ")\n";
}

// Batch mode: reads "domain [type]" lines from a text file and writes the answers to a CSV report
void batchResolve(DNSResolver& resolver, FileManager& fm, string path) {
    if (path.empty()) {
        cout << "Text file with one domain per line (optional type after it): ";
        getline(cin, path);
    }
    ifstream in(path.c_str());
    if (!in) {
        cout << "Cannot open " << path << "\n";
        return;
    }
    resolver.setQuiet(true);                                      // keep the batch output to one line per domain
    ostringstream csv;
    csv << "domain,type,status,latency_ms,first_answer\n";
    size_t total = 0, ok = 0;
    string line;
    while (getline(in, line)) {
        istringstream fields(line);
        string domain, typeText;
        fields >> domain >> typeText;
        if (domain.empty() || domain[0] == '#') continue;         // skip blank lines and comments
        ResolveResult r = typeText.empty() ? resolver.resolve(domain) : resolver.resolve(domain, typeText);
        ++total;
        if (r.success) ++ok;
        csv << domain << "," << (typeText.empty() ? "A" : typeText) << ","
            << (r.success ? r.cacheStatus : "FAILED") << "," << fixed << setprecision(1) << r.ms << ","
            << (r.success && !r.records.empty() ? r.records.front().getValue() : r.error) << "\n";
        cout << "  " << left << setw(28) << domain << setw(8) << (r.success ? r.cacheStatus : string("FAILED"))
             << right << setw(8) << fixed << setprecision(1) << r.ms << " ms  "
             << left << (r.success && !r.records.empty() ? r.records.front().getValue() : r.error) << "\n";
    }
    resolver.setQuiet(false);
    try {
        fm.exportReport("dns_batch_results.csv", csv.str());
        cout << "\n" << ok << "/" << total << " resolved. Report saved to dns_batch_results.csv\n";
    } catch (const FileIOException& e) {
        cout << "Could not save report: " << e.what() << "\n";
    }
}

void resolveDomain(DNSResolver& resolver) {
    cout << "Enter domain [type] (e.g. www.google.com  or  google.com MX): ";
    string line;
    getline(cin, line);
    resolveInput(resolver, line);
}

void runPolicyLab() {
    cout << "Number of queries to replay (20-500, default 150): ";
    string line;
    getline(cin, line);
    size_t queries = static_cast<size_t>(atoi(line.c_str()));
    if (queries < 20 || queries > 500) queries = 150;

    cout << "Simulate a server outage during the run? (y/n): ";
    getline(cin, line);
    bool outage = !line.empty() && (line[0] == 'y' || line[0] == 'Y');

    cout << "This sends real DNS queries and can take a minute or two.\n";
    string source;
    vector<PolicyReport> reports = PolicyLab::run(queries, outage, source);
    cout << "\nTraffic: " << queries << " queries from " << source << "\n";
    PolicyLab::print(reports);
}

void startWebUI(DNSResolver& resolver, FileManager& fm) {
    try {
        WebServer server(resolver, 8080, &fm);
        server.run();
    } catch (const NetworkException& e) {
        cout << "Network error: " << e.what() << "\n";
    } catch (const exception& e) {
        cout << "Error: " << e.what() << "\n";
    }
}

void switchPolicy(DNSResolver& resolver) {
    cout << "\nCurrent policy: " << resolver.policy().name() << "\n"
         << "1. Strict TTL\n"
         << "2. Serve Stale (RFC 8767)\n"
         << "3. Prefetch (last 10% of TTL)\n"
         << "4. Balanced Adaptive (Prefetch 15% + Stale 1h)\n"
         << "Select policy (1-4): ";
    string c;
    getline(cin, c);
    if (c == "1") resolver.setPolicyByKey("strict");
    else if (c == "2") resolver.setPolicyByKey("stale");
    else if (c == "3") resolver.setPolicyByKey("prefetch");
    else if (c == "4") resolver.setPolicyByKey("balanced");
    else { cout << "Unchanged.\n"; return; }
    cout << "Switched to: " << resolver.policy().name() << "\n";
}

void fileMenu(DNSResolver& resolver, FileManager& fm) {
    cout << "\n--- File Logs & Export ---\n"
         << "Log file: " << fm.logPath() << " (" << fm.fileSize(fm.logPath()) << " bytes)\n"
         << "Persistent lifetime query count: " << fm.readPersistentCounter() << "\n";
    vector<string> lines = fm.readLastLogs(10);
    if (lines.empty()) {
        cout << "No disk log entries yet.\n";
    } else {
        cout << "\nLast " << lines.size() << " disk log entries:\n";
        for (const string& l : lines) cout << "  " << l << "\n";
    }
    cout << "\nExport current cache to dns_cache_export.csv? (y/n): ";
    string ans;
    getline(cin, ans);
    if (!ans.empty() && (ans[0] == 'y' || ans[0] == 'Y')) {
        ostringstream csv;
        csv << "domain,type,records,negative,remaining_ttl_sec,preview\n";
        for (const auto& c : resolver.cache().entries()) {
            csv << c.domain << "," << DNSRecord::typeToString(c.type) << ","
                << c.records << "," << (c.negative ? "true" : "false") << ","
                << c.remaining << "," << c.preview << "\n";
        }
        try {
            fm.exportReport("dns_cache_export.csv", csv.str());
            cout << "Exported to dns_cache_export.csv\n";
        } catch (const FileIOException& e) {
            cout << "Export failed: " << e.what() << "\n";
        }
    }
}

int main(int argc, char* argv[]) {
    set_terminate(onUncaughtException);

    // Dynamic initialization & explicit memory recovery with new / delete (Unit 2 & 3)
    DNSResolver* resolver = new DNSResolver();
    FileManager* fileManager = new FileManager();
    resolver->setFileManager(fileManager);

    if (argc > 2 && string(argv[1]) == "--batch") {
        batchResolve(*resolver, *fileManager, argv[2]);
        delete fileManager;
        delete resolver;
        return 0;
    }

    if (argc > 1 && string(argv[1]) == "--web") {
        startWebUI(*resolver, *fileManager);
        delete fileManager;
        delete resolver;
        return 0;
    }

    while (true) {
        cout << "\n===== DNS Resolution System =====\n"
                "1. Resolve a domain\n"
                "2. Show DNS cache\n"
                "3. Statistics and query log\n"
                "4. Clear cache\n"
                "5. Start web UI (GUI)\n"
                "6. Cache policy lab\n"
                "7. Switch cache policy\n"
                "8. File logs & CSV export\n"
                "9. OOP & internal diagnostics\n"
                "10. Reverse lookup (IP -> name, PTR)\n"
                "11. Batch resolve from a text file\n"
                "0. Exit\n"
                "Choice (0-11, or type a domain directly): ";
        string choice;
        if (!getline(cin, choice)) break;
        size_t first = choice.find_first_not_of(" \t\r\n");
        size_t last = choice.find_last_not_of(" \t\r\n");
        choice = (first == string::npos) ? "" : choice.substr(first, last - first + 1);

        if (choice == "1")      resolveDomain(*resolver);
        else if (choice == "2") resolver->showCache();
        else if (choice == "3") resolver->showStats();
        else if (choice == "4") { resolver->clearCache(); cout << "Cache cleared.\n"; }
        else if (choice == "5") startWebUI(*resolver, *fileManager);
        else if (choice == "6") runPolicyLab();
        else if (choice == "7") switchPolicy(*resolver);
        else if (choice == "8") fileMenu(*resolver, *fileManager);
        else if (choice == "9") printResolverDiagnostics(*resolver, cout);
        else if (choice == "10") reverseLookup(*resolver);
        else if (choice == "11") batchResolve(*resolver, *fileManager, "");
        else if (choice == "0") break;
        else if (choice.find('.') != string::npos || choice.find("://") != string::npos)
                                resolveInput(*resolver, choice);
        else                    cout << "Invalid choice. Enter 0-11 (or a domain like www.openai.com).\n";
    }

    delete fileManager;
    delete resolver;
    return 0;
}
