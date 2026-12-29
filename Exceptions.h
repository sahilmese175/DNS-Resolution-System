#pragma once
#include <stdexcept>
#include <string>
using namespace std;

// Unit 4 (Hierarchical & Multilevel Inheritance) + Unit 6 (Exception Handling):
// std::runtime_error -> DNSException -> NetworkException -> TimeoutException
class DNSException : public runtime_error {
public:
    explicit DNSException(const string& message) : runtime_error(message) {}
};

class NetworkException : public DNSException {
public:
    explicit NetworkException(const string& message) : DNSException(message) {}
};

class TimeoutException : public NetworkException {
public:
    explicit TimeoutException(const string& message) : NetworkException(message) {}
};

class NXDomainException : public DNSException {      // the domain does not exist
public:
    explicit NXDomainException(const string& message) : DNSException(message) {}
};

class NoDataException : public DNSException {        // the domain exists but has no such record type
public:
    explicit NoDataException(const string& message) : DNSException(message) {}
};

class SecurityException : public DNSException {      // reply looks forged or does not match our question
public:
    explicit SecurityException(const string& message) : DNSException(message) {}
};

class FileIOException : public DNSException {        // Unit 5: file stream open/read/write error
public:
    explicit FileIOException(const string& message) : DNSException(message) {}
};
