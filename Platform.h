#pragma once
// Socket headers for Windows / Linux / macOS, plus small helpers
#ifdef _WIN32
  #ifndef NOMINMAX
  #define NOMINMAX
  #endif
  #include <winsock2.h>
  typedef SOCKET sock_t;
  #define CLOSESOCK closesocket
  #define INVALID_SOCK INVALID_SOCKET
#else
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <sys/time.h>
  #include <unistd.h>
  typedef int sock_t;
  #define CLOSESOCK close
  #define INVALID_SOCK (-1)
#endif

inline void initNetwork() {
#ifdef _WIN32
    static struct Winsock {
        Winsock() { WSADATA data; WSAStartup(MAKEWORD(2, 2), &data); }
        ~Winsock() { WSACleanup(); }
    } instance;
#endif
}

// Closes the socket automatically when it goes out of scope
struct Socket {
    sock_t s;
    explicit Socket(sock_t handle) : s(handle) {}
    ~Socket() { if (s != INVALID_SOCK) CLOSESOCK(s); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
};

inline void setTimeouts(sock_t s, int ms) {
#ifdef _WIN32
    DWORD timeout = ms;
#else
    timeval timeout{ms / 1000, (ms % 1000) * 1000};
#endif
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof timeout);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof timeout);
}
