// Forensic Log Analyzer
// Scans a server log for failed logins, extracts the user and source IP of each
// attempt, detects brute-force bursts, and writes an incident report.
//
// Build:  g++ -std=c++17 -O2 -o log_analyzer Forensic_Log_Analyzer.cpp
// Usage:  ./log_analyzer [log_file] [options]
//   --from "YYYY-MM-DD HH:MM:SS"   only analyze entries at or after this time
//   --to   "YYYY-MM-DD HH:MM:SS"   only analyze entries at or before this time
//   --threshold N                  failures from one IP that count as a burst (default 5)
//   --window S                     burst window in seconds (default 60)
//   --report FILE                  incident report path (default incident_report.csv)

#include <algorithm>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <regex>
#include <string>
#include <vector>

struct LogEntry {
    std::string timestamp;  // "YYYY-MM-DD HH:MM:SS"
    std::time_t epoch = 0;
    std::string event;      // e.g. FAILED_LOGIN, INFO
    std::string user;
    std::string ip;
    std::string raw;
};

struct Options {
    std::string logFile = "server_log.txt";
    std::string reportFile = "incident_report.csv";
    std::optional<std::string> from;
    std::optional<std::string> to;
    int threshold = 5;
    int windowSeconds = 60;
};

// Converts "YYYY-MM-DD HH:MM:SS" to seconds; returns nullopt if malformed.
std::optional<std::time_t> parseTimestamp(const std::string& ts) {
    std::tm tm{};
    if (std::sscanf(ts.c_str(), "%d-%d-%d %d:%d:%d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
                    &tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6) {
        return std::nullopt;
    }
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    return timegm(&tm);
}

// Parses one log line. Accepts both "FAILED_LOGIN: Admin" and
// "FAILED_LOGIN user=admin ip=203.0.113.5" styles.
std::optional<LogEntry> parseLine(const std::string& line) {
    static const std::regex lineRe(R"(^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+([A-Z_]+):?\s*(.*)$)");
    static const std::regex ipRe(R"(\b(\d{1,3}(?:\.\d{1,3}){3})\b)");
    static const std::regex userKeyRe(R"(user=(\S+))");

    std::smatch m;
    if (!std::regex_match(line, m, lineRe)) return std::nullopt;

    LogEntry e;
    e.timestamp = m[1];
    e.event = m[2];
    e.raw = line;
    auto epoch = parseTimestamp(e.timestamp);
    if (!epoch) return std::nullopt;
    e.epoch = *epoch;

    const std::string rest = m[3];
    std::smatch sub;
    if (std::regex_search(rest, sub, ipRe)) e.ip = sub[1];
    if (std::regex_search(rest, sub, userKeyRe)) {
        e.user = sub[1];
    } else {
        // Old format: the first word after the event is the user name.
        const auto end = rest.find_first_of(" \t");
        e.user = rest.substr(0, end);
    }
    if (e.user.empty()) e.user = "unknown";
    if (e.ip.empty()) e.ip = "unknown";
    return e;
}

bool parseArgs(int argc, char* argv[], Options& opt) {
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto next = [&]() -> std::optional<std::string> {
            if (i + 1 >= argc) return std::nullopt;
            return std::string(argv[++i]);
        };
        if (arg == "--from" || arg == "--to" || arg == "--threshold" || arg == "--window" ||
            arg == "--report") {
            auto value = next();
            if (!value) {
                std::cerr << "Missing value for " << arg << "\n";
                return false;
            }
            if (arg == "--from") opt.from = *value;
            else if (arg == "--to") opt.to = *value;
            else if (arg == "--report") opt.reportFile = *value;
            else {
                try {
                    const int n = std::stoi(*value);
                    if (n <= 0) throw std::invalid_argument("non-positive");
                    (arg == "--threshold" ? opt.threshold : opt.windowSeconds) = n;
                } catch (...) {
                    std::cerr << arg << " needs a positive whole number\n";
                    return false;
                }
            }
        } else if (arg.rfind("--", 0) == 0) {
            std::cerr << "Unknown option " << arg << "\n";
            return false;
        } else {
            opt.logFile = arg;
        }
    }
    return true;
}

int main(int argc, char* argv[]) {
    Options opt;
    if (!parseArgs(argc, argv, opt)) return 1;

    std::optional<std::time_t> fromEpoch, toEpoch;
    if (opt.from && !(fromEpoch = parseTimestamp(*opt.from))) {
        std::cerr << "Bad --from time; use \"YYYY-MM-DD HH:MM:SS\"\n";
        return 1;
    }
    if (opt.to && !(toEpoch = parseTimestamp(*opt.to))) {
        std::cerr << "Bad --to time; use \"YYYY-MM-DD HH:MM:SS\"\n";
        return 1;
    }

    std::ifstream in(opt.logFile);
    if (!in) {
        std::cerr << "Error: could not open " << opt.logFile << "\n";
        return 1;
    }

    std::vector<LogEntry> failures;
    std::string line;
    int totalLines = 0, parsedLines = 0, skippedLines = 0;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.find_first_not_of(" \t") == std::string::npos) continue;
        ++totalLines;
        auto entry = parseLine(line);
        if (!entry) {
            ++skippedLines;
            continue;
        }
        ++parsedLines;
        if (fromEpoch && entry->epoch < *fromEpoch) continue;
        if (toEpoch && entry->epoch > *toEpoch) continue;
        if (entry->event == "FAILED_LOGIN") failures.push_back(*entry);
    }

    std::cout << "--- Forensic Log Analysis: " << opt.logFile << " ---\n";
    std::cout << "Lines read: " << totalLines << " | parsed: " << parsedLines
              << " | unrecognized: " << skippedLines << "\n";
    std::cout << "Failed login attempts in range: " << failures.size() << "\n\n";

    // Group failures by source IP and by targeted user.
    std::map<std::string, std::vector<LogEntry>> byIp;
    std::map<std::string, int> byUser;
    for (const auto& f : failures) {
        byIp[f.ip].push_back(f);
        ++byUser[f.user];
    }

    // Brute-force detection: a sliding window over each IP's failures.
    struct Burst {
        std::string ip, start, end;
        int count;
    };
    std::vector<Burst> bursts;
    for (auto& [ip, list] : byIp) {
        std::sort(list.begin(), list.end(),
                  [](const LogEntry& a, const LogEntry& b) { return a.epoch < b.epoch; });
        size_t left = 0;
        int best = 0;
        size_t bestL = 0, bestR = 0;
        for (size_t right = 0; right < list.size(); ++right) {
            while (list[right].epoch - list[left].epoch > opt.windowSeconds) ++left;
            const int count = static_cast<int>(right - left + 1);
            if (count > best) {
                best = count;
                bestL = left;
                bestR = right;
            }
        }
        if (ip != "unknown" && best >= opt.threshold) {
            bursts.push_back({ip, list[bestL].timestamp, list[bestR].timestamp, best});
        }
    }

    std::cout << "Failures by source IP:\n";
    for (const auto& [ip, list] : byIp) {
        std::cout << "  " << ip << ": " << list.size() << "\n";
    }
    std::cout << "\nFailures by targeted user:\n";
    for (const auto& [user, count] : byUser) {
        std::cout << "  " << user << ": " << count << "\n";
    }

    std::cout << "\nPossible brute-force attacks (" << opt.threshold << "+ failures within "
              << opt.windowSeconds << "s from one IP):\n";
    if (bursts.empty()) std::cout << "  none detected\n";
    for (const auto& b : bursts) {
        std::cout << "  [ALERT] " << b.ip << ": " << b.count << " failures between " << b.start
                  << " and " << b.end << "\n";
    }

    std::ofstream report(opt.reportFile);
    if (!report) {
        std::cerr << "Error: could not write " << opt.reportFile << "\n";
        return 1;
    }
    report << "timestamp,event,user,source_ip,flagged_brute_force\n";
    for (const auto& f : failures) {
        const bool flagged = std::any_of(bursts.begin(), bursts.end(), [&](const Burst& b) {
            return b.ip == f.ip && f.timestamp >= b.start && f.timestamp <= b.end;
        });
        report << f.timestamp << "," << f.event << "," << f.user << "," << f.ip << ","
               << (flagged ? "yes" : "no") << "\n";
    }
    std::cout << "\nIncident report written to " << opt.reportFile << "\n";
    return 0;
}
