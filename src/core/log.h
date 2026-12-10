#pragma once

// Lightweight logger.
//
// Uses a tiny "{}" substitution helper rather than <format>, because the
// standard formatter requires a compile-time format string and the standard
// library's implementation is still churning across toolset versions.

#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <type_traits>
#include <utility>

namespace kartgib {

enum class LogLevel : uint8_t {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Critical = 5
};

namespace detail {

// Applies a brace specifier to a value.
//
// Supports the subset that actually appears in log messages:
//   {}        plain value
//   {:N}      minimum field width
//   {:.Nf}    fixed-point with N decimals
//   {:x}      hexadecimal
inline void FormatValue(std::ostringstream& ss, const std::string& spec, const auto& value) {
    using T = std::remove_cv_t<std::remove_reference_t<decltype(value)>>;

    if (spec.empty()) {
        ss << value;
        return;
    }

    // The spec is the text between the braces, e.g. ":0f".
    std::string s = (spec[0] == ':') ? spec.substr(1) : spec;

    std::size_t width = 0;
    bool has_width = false;
    std::size_t precision = 0;
    bool has_precision = false;
    char type = 0;

    std::size_t i = 0;
    if (i < s.size() && (s[i] == '+' || s[i] == '-')) ++i;  // sign
    if (i < s.size() && s[i] == '0') ++i;                  // zero pad
    if (i < s.size() && (s[i] == '<' || s[i] == '>' || s[i] == '^')) ++i;  // align

    const std::size_t width_start = i;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
    if (i > width_start) {
        width = static_cast<std::size_t>(std::stoul(s.substr(width_start, i - width_start)));
        has_width = true;
    }

    if (i < s.size() && s[i] == '.') {
        ++i;
        const std::size_t prec_start = i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
        precision = static_cast<std::size_t>(std::stoul(s.substr(prec_start, i - prec_start)));
        has_precision = true;
    }

    if (i < s.size()) type = s[i];

    if (type == 'x' || type == 'X' || type == 'o' || type == 'b') {
        if (type == 'x') ss << std::hex;
        else if (type == 'X') ss << std::hex << std::uppercase;
        else if (type == 'o') ss << std::oct;
        else ss << std::boolalpha;
        if (has_width) ss << std::setw(static_cast<int>(width));
        ss << value;
        ss << std::dec << std::noboolalpha;
        return;
    }

    if constexpr (std::is_floating_point_v<T>) {
        if (has_precision) ss << std::fixed << std::setprecision(static_cast<int>(precision));
    }
    if (has_width) ss << std::setw(static_cast<int>(width));
    ss << value;
    if constexpr (std::is_floating_point_v<T>) {
        if (has_precision) ss << std::defaultfloat;
    }
}

inline void FormatTo(std::ostringstream& ss, const std::string& fmt) {
    ss << fmt;
}

template <typename T, typename... Rest>
void FormatTo(std::ostringstream& ss, const std::string& fmt, T&& value, Rest&&... rest) {
    const std::size_t open = fmt.find('{');
    if (open == std::string::npos) {
        ss << fmt;
        return;
    }
    const std::size_t close = fmt.find('}', open);
    if (close == std::string::npos) {
        ss << fmt;
        return;
    }

    ss << fmt.substr(0, open);
    FormatValue(ss, fmt.substr(open + 1, close - open - 1), value);
    FormatTo(ss, fmt.substr(close + 1), std::forward<Rest>(rest)...);
}

template <typename... Args>
std::string Format(const std::string& fmt, Args&&... args) {
    std::ostringstream ss;
    FormatTo(ss, fmt, std::forward<Args>(args)...);
    return ss.str();
}

} // namespace detail

class Log {
public:
    static void Init(LogLevel level = LogLevel::Info) { current_level_ = level; }
    static void SetLevel(LogLevel level) { current_level_ = level; }
    static LogLevel GetLevel() { return current_level_; }

    template <typename... Args>
    static void Trace(const std::string& fmt, Args&&... args) {
        Write(LogLevel::Trace, detail::Format(fmt, std::forward<Args>(args)...));
    }
    template <typename... Args>
    static void Debug(const std::string& fmt, Args&&... args) {
        Write(LogLevel::Debug, detail::Format(fmt, std::forward<Args>(args)...));
    }
    template <typename... Args>
    static void Info(const std::string& fmt, Args&&... args) {
        Write(LogLevel::Info, detail::Format(fmt, std::forward<Args>(args)...));
    }
    template <typename... Args>
    static void Warn(const std::string& fmt, Args&&... args) {
        Write(LogLevel::Warn, detail::Format(fmt, std::forward<Args>(args)...));
    }
    template <typename... Args>
    static void Error(const std::string& fmt, Args&&... args) {
        Write(LogLevel::Error, detail::Format(fmt, std::forward<Args>(args)...));
    }
    template <typename... Args>
    static void Critical(const std::string& fmt, Args&&... args) {
        Write(LogLevel::Critical, detail::Format(fmt, std::forward<Args>(args)...));
    }

private:
    static void Write(LogLevel level, const std::string& message) {
        if (level < current_level_) return;

        static const char* kLevelNames[] = {"TRACE", "DEBUG", "INFO ", "WARN ", "ERROR", "CRIT "};

        const auto now = std::chrono::system_clock::now();
        const std::time_t t = std::chrono::system_clock::to_time_t(now);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            now.time_since_epoch()) % 1000;

        std::lock_guard<std::mutex> lock(mutex_);
        std::cout << '[' << std::put_time(std::localtime(&t), "%H:%M:%S") << '.'
                  << std::setw(3) << std::setfill('0') << ms.count() << std::setfill(' ')
                  << "] [" << kLevelNames[static_cast<int>(level)] << "] " << message << '\n';
        std::cout.flush();
    }

    static LogLevel current_level_;
    static std::mutex mutex_;
};

inline LogLevel Log::current_level_ = LogLevel::Info;
inline std::mutex Log::mutex_;

} // namespace kartgib

#define KG_TRACE(...) kartgib::Log::Trace(__VA_ARGS__)
#define KG_DEBUG(...) kartgib::Log::Debug(__VA_ARGS__)
#define KG_INFO(...)  kartgib::Log::Info(__VA_ARGS__)
#define KG_WARN(...)  kartgib::Log::Warn(__VA_ARGS__)
#define KG_ERROR(...) kartgib::Log::Error(__VA_ARGS__)
#define KG_CRITICAL(...) kartgib::Log::Critical(__VA_ARGS__)
