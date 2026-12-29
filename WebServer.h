#pragma once
#include <string>
#include "DNSResolver.h"
#include "FileManager.h"
using namespace std;

// Small local HTTP server: serves the web page and a JSON/export API used by the browser UI
class WebServer {
    DNSResolver& resolver_;
    int port_;
    FileManager* fileManager_;

    string handle(const string& method, const string& path, const string& query);

public:
    // Constructor with default arguments (Unit 3)
    WebServer(DNSResolver& resolver, int port = 8080, FileManager* fileManager = nullptr)
        : resolver_(resolver), port_(port), fileManager_(fileManager) {}

    void run();    // blocks until the program is closed (Ctrl+C)
};
