#pragma once
#include <chrono>
using namespace std;

// Abstract clock: the cache can run on real time or on a simulated timeline
class TimeSource {
public:
    virtual ~TimeSource() {}
    virtual double now() const = 0;    // seconds
};

class SystemTime : public TimeSource {
    chrono::steady_clock::time_point start_;
public:
    SystemTime() : start_(chrono::steady_clock::now()) {}
    double now() const override {
        return chrono::duration<double>(chrono::steady_clock::now() - start_).count();
    }
};

class SimulatedTime : public TimeSource {
    double current_;
public:
    SimulatedTime() : current_(0) {}
    double now() const override { return current_; }
    void advance(double seconds) { current_ += seconds; }
};
