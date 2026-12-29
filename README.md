# DNS Resolution System

A C++ based DNS Resolution System developed as an **Object-Oriented Programming (OOP) Course Project**. It demonstrates hierarchical domain name resolution, DNS caching, multiple cache policies, performance monitoring, and a browser-based interface.

## Features

- **DNS Resolution:** Resolves domain names into IP addresses using Root, TLD, and Authoritative DNS servers.
- **DNS Caching:** Stores DNS records to reduce repeated lookups and improve resolution performance.
- **Cache Policies:** Supports Strict TTL, Serve Stale, Prefetch, and Balanced Adaptive policies.
- **Reverse DNS Lookup:** Supports IPv4 reverse lookup using PTR records.
- **Web Interface:** Provides a browser-based GUI for DNS operations.
- **Statistics & Monitoring:** Tracks cache hits, misses, query history, and resolution performance.
- **Batch Resolution:** Resolves multiple domains from a text file.
- **File Management:** Maintains query logs and exports data in CSV and JSON formats.
- **Policy Comparison:** Compares caching strategies using workload simulations and performance metrics.

## Technologies Used

- **Language:** C++14
- **Frontend:** HTML, CSS, JavaScript
- **Compiler:** GCC / MinGW
- **Tools:** Visual Studio Code, Git, GitHub

## OOP Concepts Implemented

| Concept | Implementation |
|---|---|
| Encapsulation | Data hiding using classes and access specifiers |
| Abstraction | Interfaces and abstract classes |
| Inheritance | Cache policy implementations |
| Polymorphism | Virtual functions and runtime policy selection |
| Composition | DNSResolver with DNSCache and DelegationCache |
| Templates | Generic classes and functions |
| Exception Handling | Custom exceptions and error handling |
| Function Overloading | Multiple function implementations |

## Project Structure

```text
DNS-Resolution-System/
│
├── main.cpp
├── DNSResolver.cpp / .h
├── DNSCache.cpp / .h
├── DNSPacket.cpp / .h
├── DelegationCache.cpp / .h
├── FileManager.cpp / .h
├── WebServer.cpp / .h
├── Workload.cpp / .h
├── PolicyLab.cpp / .h
│
├── servers/
├── models/
├── tests/
├── web/
│
├── AdmissionPolicy.h
├── CachePolicy.h
├── Exceptions.h
├── Interfaces.h
├── Templates.h
├── TimeSource.h
│
├── build.bat
├── Makefile
└── .gitignore
```

## Installation & Execution

**Prerequisites:** GCC compiler with C++14 support.

**1. Clone the repository**

```bash
git clone https://github.com/sahilmese175/DNS-Resolution-System.git
cd DNS-Resolution-System
```

**2. Build the project**

Windows:

```powershell
.\build.bat
```

Linux:

```bash
make
```

**3. Run the application**

Windows:

```powershell
.\dns.exe
```

Linux:

```bash
./dns
```

## Web Interface

1. Run the application.
2. Select option `5` from the main menu.
3. Open the following URL in your browser:

```text
http://localhost:8080
```

## Project Information

| | |
|---|---|
| Project | DNS Resolution System |
| Subject | Object-Oriented Programming |
| Language | C++ |
| Standard | C++14 |
| Project Type | Academic Course Project |

**GitHub Repository:** [DNS Resolution System](https://github.com/sahilmese175/DNS-Resolution-System)