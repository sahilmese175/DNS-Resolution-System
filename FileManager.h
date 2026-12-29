#pragma once
#include <string>
#include <vector>
#include "Interfaces.h"
using namespace std;

// Unit 5 (File Handling) & Unit 6 (SRP, Nested Try, FileIOException):
// Handles persistent query logs, binary stats counters, sequential CSV/JSON exports,
// and file-pointer (seekg/tellg/seekp/tellp) inspection.
class FileManager : public IReportExporter {
    string logPath_;
    string statsPath_;

public:
    explicit FileManager(string logPath = "dns_query_history.log",
                         string statsPath = "dns_stats.bin");

    const string& logPath() const { return logPath_; }
    const string& statsPath() const { return statsPath_; }

    // Appends one sequential log entry using ios::out | ios::app
    void appendQueryLog(const string& timestamp, const string& domain,
                        const string& type, const string& status, double ms) const;

    // Reads the last N lines using file pointers (seekg / tellg / ios::end / ios::beg)
    vector<string> readLastLogs(size_t maxLines = 25) const;

    // Clears the persistent log file using ios::out | ios::trunc
    void clearQueryLog() const;

    // Uses ios::ate + tellg() to get exact byte size
    long long fileSize(const string& path) const;

    // Uses fstream (ios::in | ios::out | ios::binary) with seekp/seekg to update persistent query counter
    unsigned long long incrementPersistentCounter() const;
    unsigned long long readPersistentCounter() const;

    // Implements IReportExporter: writes CSV/JSON reports sequentially with error checking
    bool exportReport(const string& path, const string& content) const override;
};
