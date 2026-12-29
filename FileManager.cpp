#include "FileManager.h"
#include "Exceptions.h"
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <sstream>

FileManager::FileManager(string logPath, string statsPath)
    : logPath_(move(logPath)), statsPath_(move(statsPath)) {}

void FileManager::appendQueryLog(const string& timestamp, const string& domain,
                                 const string& type, const string& status, double ms) const {
    // Nested try-catch (Unit 6): inner try attempts primary log path; outer recovers or wraps FileIOException
    try {
        try {
            ofstream out(logPath_.c_str(), ios::out | ios::app);
            if (!out.is_open() || out.fail()) {
                throw FileIOException("cannot open query log file for appending: " + logPath_);
            }
            out << timestamp << "," << domain << "," << type << "," << status << ","
                << fixed << setprecision(1) << ms << "\n";
            out.flush();
            if (out.bad()) {
                out.clear();
                throw FileIOException("stream write failure on " + logPath_);
            }
            out.close();
        } catch (const FileIOException&) {
            throw;
        }
    } catch (const DNSException&) {
        throw;
    }
}

long long FileManager::fileSize(const string& path) const {
    ifstream in(path.c_str(), ios::in | ios::binary | ios::ate);
    if (!in.is_open()) return 0;
    ifstream::pos_type size = in.tellg();
    if (size < 0) {
        in.clear();
        return 0;
    }
    return static_cast<long long>(size);
}

vector<string> FileManager::readLastLogs(size_t maxLines) const {
    vector<string> lines;
    ifstream in(logPath_.c_str(), ios::in | ios::binary);
    if (!in.is_open()) return lines;

    // File pointers & manipulators (Unit 5): seekg / tellg from ios::end
    in.seekg(0, ios::end);
    long long endPos = static_cast<long long>(in.tellg());
    if (endPos <= 0) return lines;

    // Walk backward from the end until maxLines newlines are found or start of file is reached
    long long pos = endPos - 1;
    size_t newlines = 0;
    while (pos > 0) {
        in.seekg(pos, ios::beg);
        char c = '\0';
        in.get(c);
        if (in.eof()) {
            in.clear();
            break;
        }
        if (c == '\n' && pos < endPos - 1) {
            ++newlines;
            if (newlines >= maxLines) {
                ++pos;
                break;
            }
        }
        --pos;
    }

    in.clear();
    in.seekg(pos, ios::beg);
    string line;
    while (getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) lines.push_back(line);
    }
    if (in.bad()) {
        in.clear();
        throw FileIOException("error reading query log file: " + logPath_);
    }
    in.close();
    return lines;
}

void FileManager::clearQueryLog() const {
    ofstream out(logPath_.c_str(), ios::out | ios::trunc);
    if (!out.is_open() || out.fail()) {
        throw FileIOException("cannot truncate query log file: " + logPath_);
    }
    out.close();
}

unsigned long long FileManager::readPersistentCounter() const {
    ifstream in(statsPath_.c_str(), ios::in | ios::binary);
    if (!in.is_open()) return 0;
    unsigned long long count = 0;
    in.read(reinterpret_cast<char*>(&count), sizeof(count));
    if (in.fail() || in.gcount() != static_cast<streamsize>(sizeof(count))) {
        in.clear();
        return 0;
    }
    in.close();
    return count;
}

unsigned long long FileManager::incrementPersistentCounter() const {
    unsigned long long count = 0;
    fstream fs(statsPath_.c_str(), ios::in | ios::out | ios::binary);
    if (!fs.is_open()) {
        // File does not exist yet: create with ios::out | ios::binary | ios::trunc
        ofstream create(statsPath_.c_str(), ios::out | ios::binary | ios::trunc);
        if (!create.is_open()) throw FileIOException("cannot create binary stats file: " + statsPath_);
        count = 1;
        create.write(reinterpret_cast<const char*>(&count), sizeof(count));
        create.close();
        return count;
    }

    fs.seekg(0, ios::beg);
    fs.read(reinterpret_cast<char*>(&count), sizeof(count));
    if (fs.fail() || fs.gcount() != static_cast<streamsize>(sizeof(count))) {
        fs.clear();
        count = 0;
    }
    ++count;
    fs.seekp(0, ios::beg);
    fs.write(reinterpret_cast<const char*>(&count), sizeof(count));
    fs.flush();
    if (fs.bad()) {
        fs.clear();
        throw FileIOException("failed updating binary stats file: " + statsPath_);
    }
    fs.close();
    return count;
}

bool FileManager::exportReport(const string& path, const string& content) const {
    ofstream out(path.c_str(), ios::out | ios::trunc | ios::binary);
    if (!out.is_open() || out.fail()) {
        throw FileIOException("cannot open export file: " + path);
    }
    out.write(content.data(), static_cast<streamsize>(content.size()));
    out.flush();
    bool ok = out.good();
    out.close();
    if (!ok) throw FileIOException("failed writing export file: " + path);
    return true;
}
