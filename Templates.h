#pragma once
#include <algorithm>
#include <cstddef>
#include <sstream>
#include <string>
#include <vector>
using namespace std;

// Unit 6 (Generic Programming): Function templates
template <class T>
inline string toStr(T value) {
    ostringstream out;
    out << value;
    return out.str();
}

template <class T>
inline T clampValue(T value, T low, T high) {
    return (value < low) ? low : ((value > high) ? high : value);
}

// Unit 2, 3 & 6: Generic RingBuffer class template demonstrating:
// - Constructor with default arguments
// - Dynamic memory allocation with `new[]` and recovery with `delete[]`
// - Copy constructor and copy assignment operator using `this`
// - Destructor
template <typename T>
class RingBuffer {
    T* buffer_;
    size_t capacity_;
    size_t head_;
    size_t count_;

public:
    explicit RingBuffer(size_t capacity = 64)
        : buffer_(nullptr), capacity_(capacity > 0 ? capacity : 1), head_(0), count_(0) {
        buffer_ = new T[capacity_];
    }

    RingBuffer(const RingBuffer& other)
        : buffer_(new T[other.capacity_]), capacity_(other.capacity_), head_(other.head_), count_(other.count_) {
        for (size_t i = 0; i < capacity_; ++i) buffer_[i] = other.buffer_[i];
    }

    RingBuffer& operator=(const RingBuffer& other) {
        if (this == &other) return *this;
        T* fresh = new T[other.capacity_];
        for (size_t i = 0; i < other.capacity_; ++i) fresh[i] = other.buffer_[i];
        delete[] buffer_;
        this->buffer_ = fresh;
        this->capacity_ = other.capacity_;
        this->head_ = other.head_;
        this->count_ = other.count_;
        return *this;
    }

    ~RingBuffer() {
        delete[] buffer_;
        buffer_ = nullptr;
    }

    void push(const T& item) {
        size_t pos = (head_ + count_) % capacity_;
        buffer_[pos] = item;
        if (count_ < capacity_) ++count_;
        else head_ = (head_ + 1) % capacity_;
    }

    void clear() {
        head_ = 0;
        count_ = 0;
    }

    size_t size() const { return count_; }
    size_t capacity() const { return capacity_; }
    bool empty() const { return count_ == 0; }

    vector<T> items() const {
        vector<T> out;
        out.reserve(count_);
        for (size_t i = 0; i < count_; ++i) {
            out.push_back(buffer_[(head_ + i) % capacity_]);
        }
        return out;
    }
};

// Unit 6: Generic numeric statistics accumulator
template <typename T>
class StatsAccumulator {
    vector<T> values_;
    T sum_;

public:
    StatsAccumulator() : sum_(T()) {}

    void add(const T& v) {
        values_.push_back(v);
        sum_ = sum_ + v;
    }

    size_t count() const { return values_.size(); }

    double mean() const {
        return values_.empty() ? 0.0 : static_cast<double>(sum_) / values_.size();
    }

    T minVal() const {
        return values_.empty() ? T() : *min_element(values_.begin(), values_.end());
    }

    T maxVal() const {
        return values_.empty() ? T() : *max_element(values_.begin(), values_.end());
    }

    double percentile(double fraction) const {
        if (values_.empty()) return 0.0;
        vector<T> sorted = values_;
        sort(sorted.begin(), sorted.end());
        size_t index = static_cast<size_t>(fraction * (sorted.size() - 1) + 0.5);
        return static_cast<double>(sorted[index]);
    }
};
