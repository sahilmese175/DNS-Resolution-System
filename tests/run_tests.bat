@echo off
cd /d "%~dp0.."
g++ -std=c++14 -I. tests/test_admission.cpp DNSResolver.cpp DNSCache.cpp DelegationCache.cpp DNSPacket.cpp FileManager.cpp models/DNSRecord.cpp servers/DNSServer.cpp servers/RootServer.cpp servers/TLDServer.cpp servers/AuthoritativeServer.cpp -o test_admission.exe -lws2_32 && test_admission.exe
