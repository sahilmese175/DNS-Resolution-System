# Linux / macOS build:  make        then  ./dns        (or ./dns --web)
# Run the tests:        make test
CXX      ?= g++
CXXFLAGS ?= -std=c++14 -Wall -I.
SRC = main.cpp DNSResolver.cpp DNSCache.cpp DelegationCache.cpp DNSPacket.cpp FileManager.cpp \
      Workload.cpp PolicyLab.cpp WebServer.cpp models/DNSRecord.cpp \
      servers/DNSServer.cpp servers/RootServer.cpp servers/TLDServer.cpp servers/AuthoritativeServer.cpp

dns: $(SRC)
	$(CXX) $(CXXFLAGS) $(SRC) -o dns

test:
	sh tests/run_tests.sh

clean:
	rm -f dns dns.exe

.PHONY: test clean
