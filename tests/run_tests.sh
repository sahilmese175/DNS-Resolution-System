#!/bin/sh
# Builds and runs the admission tests on Linux/macOS (the tests use a scripted hierarchy, no network).
cd "$(dirname "$0")/.." && g++ -std=c++14 -Wall -I. tests/test_admission.cpp DNSResolver.cpp DNSCache.cpp \
  DelegationCache.cpp DNSPacket.cpp FileManager.cpp models/DNSRecord.cpp servers/DNSServer.cpp servers/RootServer.cpp \
  servers/TLDServer.cpp servers/AuthoritativeServer.cpp -o /tmp/test_admission && /tmp/test_admission
