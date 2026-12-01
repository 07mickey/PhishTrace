/**
 * @file main.cpp
 * @brief PhishTrace Core Detection Engine: Unifying Trie, Hash Table, and Edit Distance.
 *
 * Member 4 Responsibilities: DSA Algorithm Developer & Evaluation Engineer
 */

#include <iostream>
#include <chrono>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdlib>
#include "url_parser.h"
#include "trie.h"
#include "hash_lookup.h"
#include "edit_distance.h"
#include "json_helper.h"

using namespace phishtrace;

struct EngineConfig {
    int version = 4; // 1: Trie only, 2: Hash only, 3: Trie+Hash, 4: All
    std::string data_dir = ""; // Explicit data directory from CLI --data-dir
    std::string patterns_path = "trie_vocabulary.csv";
    std::string blacklist_path = "hash_indicators.csv";
    std::string brands_path = "reference_domains.csv";
    int max_edit_distance = 2;
};

class PhishTraceEngine {
public:
    PhishTraceEngine() = default;

    static std::string resolve_file_path(const std::string& explicit_data_dir, const std::string& filename, const std::string& legacy_alt) {
        // 1. Check explicit CLI data directory
        if (!explicit_data_dir.empty()) {
            std::string p1 = explicit_data_dir + "/" + filename;
            std::ifstream f1(p1);
            if (f1.is_open()) return p1;
            std::string p2 = explicit_data_dir + "/" + legacy_alt;
            std::ifstream f2(p2);
            if (f2.is_open()) return p2;
            return p1; // Explicit directory requested; do not silently fallback to synthetic/other dirs
        }

        // 2. Check explicit environment variable
        const char* env_dir = std::getenv("PHISHTRACE_DATA_DIR");
        if (env_dir && *env_dir) {
            std::string p1 = std::string(env_dir) + "/" + filename;
            std::ifstream f1(p1);
            if (f1.is_open()) return p1;
            std::string p2 = std::string(env_dir) + "/" + legacy_alt;
            std::ifstream f2(p2);
            if (f2.is_open()) return p2;
            return p1; // Explicit env variable requested; do not silently fallback
        }

        // 3. Candidate directory roots to search.
        // Search reference directories BEFORE synthetic test directories
        // so that the production runtime does not silently fall back to synthetic
        // fixtures when reference files are available.
        std::vector<std::string> search_dirs = {
            "../c++/PhishTrace/dsa_engine/data",
            "c++/PhishTrace/dsa_engine/data",
            "dsa_engine/data",
            "../dsa_engine/data",
            "../../dsa_engine/data",
            "../../../dsa_engine/data",
            "../../c++/PhishTrace/dsa_engine/data",
            "../../../c++/PhishTrace/dsa_engine/data",
            "data/reference",
            "../data/reference",
            "../../data/reference",
            "data",
            "../data",
            "../../data",
            "data/synthetic",
            "../data/synthetic",
            "../../data/synthetic",
            "../../../data/synthetic",
            "PhishTrace/data/synthetic",
            "../PhishTrace/data/synthetic",
            "../../PhishTrace/data/synthetic",
            "../../../PhishTrace/data/synthetic"
        };

        for (const auto& dir : search_dirs) {
            std::string p_alt = dir + "/" + legacy_alt;
            std::ifstream f_alt(p_alt);
            if (f_alt.is_open()) return p_alt;

            std::string p_fn = dir + "/" + filename;
            std::ifstream f_fn(p_fn);
            if (f_fn.is_open()) return p_fn;
        }

        return filename;
    }

    bool initialize(const EngineConfig& config, std::string& err_msg) {
        config_ = config;

        // Resolve data paths
        std::string resolved_patterns = resolve_file_path(config_.data_dir, config_.patterns_path, "suspicious_patterns.txt");
        std::string resolved_blacklist = resolve_file_path(config_.data_dir, config_.blacklist_path, "known_malicious.txt");
        std::string resolved_brands = resolve_file_path(config_.data_dir, config_.brands_path, "reference_brands.txt");

        // Verify and load Trie patterns if needed (Versions 1, 3, 4)
        if (config_.version == 1 || config_.version == 3 || config_.version == 4) {
            size_t n = trie_.load_from_file(resolved_patterns);
            if (n == 0) {
                err_msg = "Failed to load patterns from: " + resolved_patterns;
                return false;
            }
        }

        // Verify and load Known Malicious list if needed (Versions 2, 3, 4)
        if (config_.version == 2 || config_.version == 3 || config_.version == 4) {
            size_t n = hash_lookup_.load_from_file(resolved_blacklist);
            if (n == 0) {
                err_msg = "Failed to load blacklist from: " + resolved_blacklist;
                return false;
            }
        }

        // Verify and load Reference Brands if needed (Version 4)
        if (config_.version == 4) {
            size_t n = edit_distance_.load_reference_brands(resolved_brands);
            if (n == 0) {
                err_msg = "Failed to load reference brands from: " + resolved_brands;
                return false;
            }
        }

        initialized_ = true;
        return true;
    }

    std::string process_request(const RequestPayload& req) {
        auto start_time = std::chrono::high_resolution_clock::now();

        if (req.url.empty()) {
            auto end_time = std::chrono::high_resolution_clock::now();
            double duration = std::chrono::duration<double, std::milli>(end_time - start_time).count();
            return JSONHelper::serialize_error_response(
                req.request_id, req.has_request_id, "EMPTY_URL", "Empty URL input provided", duration);
        }

        ParsedURL parsed = URLParser::parse(req.url);
        if (parsed.host.empty() && !req.hostname.empty()) {
            parsed.host = URLParser::normalize_hostname(req.hostname);
        }

        if (parsed.host.empty()) {
            auto end_time = std::chrono::high_resolution_clock::now();
            double duration = std::chrono::duration<double, std::milli>(end_time - start_time).count();
            return JSONHelper::serialize_error_response(
                req.request_id, req.has_request_id, "INVALID_HOSTNAME", "URL must include a valid hostname.", duration);
        }

        int active_version = (req.version >= 1 && req.version <= 4) ? req.version : config_.version;

        std::vector<PatternMatch> trie_matches;
        LookupResult hash_result;
        std::vector<SimilarDomainMatch> edit_matches;

        // Step 1: Trie Pattern Matching (Versions 1, 3, 4)
        if (active_version == 1 || active_version == 3 || active_version == 4) {
            trie_matches = trie_.scan_url(parsed);
        }

        // Step 2: Hash Table Known-Malicious Lookup (Versions 2, 3, 4)
        if (active_version == 2 || active_version == 3 || active_version == 4) {
            hash_result = hash_lookup_.lookup(parsed);
        }

        // Step 3: Restricted Damerau-Levenshtein (OSA) Lookalike Detection (Version 4)
        if (active_version == 4) {
            edit_matches = edit_distance_.detect_lookalikes(parsed, config_.max_edit_distance);
        }

        auto end_time = std::chrono::high_resolution_clock::now();
        double duration_ms = std::chrono::duration<double, std::milli>(end_time - start_time).count();

        return JSONHelper::serialize_evidence_response(
            req.request_id,
            req.has_request_id,
            parsed,
            trie_matches,
            hash_result,
            edit_matches,
            config_.max_edit_distance,
            duration_ms
        );
    }

    std::string analyze_url(const std::string& raw_url, int version_override = -1) {
        RequestPayload req;
        req.url = raw_url;
        req.version = (version_override >= 1 && version_override <= 4) ? version_override : config_.version;
        return process_request(req);
    }

    const Trie& get_trie() const { return trie_; }
    const HashLookup& get_hash_lookup() const { return hash_lookup_; }
    const EditDistanceEngine& get_edit_distance() const { return edit_distance_; }

private:
    EngineConfig config_;
    bool initialized_ = false;
    Trie trie_;
    HashLookup hash_lookup_;
    EditDistanceEngine edit_distance_;
};

void print_usage(const char* prog) {
    std::cout << "PhishTrace Core Detection Engine (C++17 DSA Subsystem)\n";
    std::cout << "Usage:\n";
    std::cout << "  " << prog << "                      (Default: Reads JSON request from stdin, outputs JSON to stdout)\n";
    std::cout << "  " << prog << " --json              (Explicit stdin JSON mode)\n";
    std::cout << "  " << prog << " --url <URL> [--version <1|2|3|4>] [--patterns <file>] [--blacklist <file>] [--brands <file>]\n";
    std::cout << "  " << prog << " --stream            (Persistent process mode: newline-delimited JSON or URLs over stdin)\n";
    std::cout << "  " << prog << " --batch <in> <out>   (Reads newline-delimited URLs, outputs JSON array)\n";
    std::cout << "  " << prog << " --help               (Displays this usage help)\n";
}

int main(int argc, char* argv[]) {
    // Fast I/O
    std::ios_base::sync_with_stdio(false);
    std::cin.tie(NULL);

    EngineConfig config;
    std::string target_url;
    bool explicit_json_flag = false;
    bool stream_mode = false;
    bool batch_mode = false;
    bool cli_url_mode = false;
    std::string batch_in, batch_out;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--url" && i + 1 < argc) {
            target_url = argv[++i];
            cli_url_mode = true;
        } else if (arg == "--version" && i + 1 < argc) {
            config.version = std::stoi(argv[++i]);
        } else if (arg == "--patterns" && i + 1 < argc) {
            config.patterns_path = argv[++i];
        } else if (arg == "--blacklist" && i + 1 < argc) {
            config.blacklist_path = argv[++i];
        } else if (arg == "--brands" && i + 1 < argc) {
            config.brands_path = argv[++i];
        } else if (arg == "--data-dir" && i + 1 < argc) {
            config.data_dir = argv[++i];
        } else if (arg == "--json") {
            explicit_json_flag = true;
        } else if (arg == "--stream" || arg == "--ndjson") {
            stream_mode = true;
        } else if (arg == "--batch" && i + 2 < argc) {
            batch_mode = true;
            batch_in = argv[++i];
            batch_out = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        }
    }

    PhishTraceEngine engine;
    std::string err_msg;
    if (!engine.initialize(config, err_msg)) {
        std::cerr << "[ERROR] Engine initialization failed: " << err_msg << "\n";
        std::cout << JSONHelper::serialize_error_response("", false, "INIT_FAILURE", err_msg, 0.0) << "\n";
        return 1;
    }

    // Mode 1: High-Performance Persistent Stream Mode
    if (stream_mode) {
        std::string line;
        while (std::getline(std::cin, line)) {
            line = URLParser::trim(line);
            if (line.empty() || line[0] == '#') continue;
            if (line == "EXIT" || line == "QUIT" || line == "{\"cmd\":\"exit\"}") {
                break;
            }

            RequestPayload req;
            if (line.front() == '{' && line.back() == '}') {
                req = JSONHelper::parse_request(line);
            } else {
                req.url = line;
            }

            if (req.url.empty()) {
                std::cout << JSONHelper::serialize_error_response(req.request_id, req.has_request_id, "EMPTY_PAYLOAD", "Empty line payload", 0.0) << "\n";
            } else {
                std::string result = engine.process_request(req);
                std::cout << result << "\n";
            }
            std::cout.flush();
        }
        return 0;
    }

    // Mode 2: Batch Mode
    if (batch_mode) {
        std::ifstream fin(batch_in);
        if (!fin.is_open()) {
            std::cerr << "[ERROR] Cannot open batch input: " << batch_in << "\n";
            return 1;
        }
        std::ofstream fout(batch_out);
        if (!fout.is_open()) {
            std::cerr << "[ERROR] Cannot open batch output: " << batch_out << "\n";
            return 1;
        }

        fout << "[\n";
        std::string line;
        bool first = true;
        while (std::getline(fin, line)) {
            line = URLParser::trim(line);
            if (line.empty() || line[0] == '#') continue;

            if (!first) fout << ",\n";
            first = false;
            fout << engine.analyze_url(line);
        }
        fout << "\n]\n";
        return 0;
    }

    // Mode 3: Direct URL via CLI argument
    if (cli_url_mode && !target_url.empty()) {
        std::string result = engine.analyze_url(target_url, config.version);
        std::cout << result << "\n";
        return 0;
    }

    // Mode 4 (DEFAULT): JSON via STDIN (for Python bridge and standard IPC)
    // Invoked when argc == 1 (bare executable call) or with explicit --json flag
    std::ostringstream buffer;
    buffer << std::cin.rdbuf();
    std::string input_json = buffer.str();

    if (input_json.empty()) {
        std::cout << JSONHelper::serialize_error_response("", false, "NO_INPUT", "No JSON payload received on stdin", 0.0) << "\n";
        return 0;
    }

    RequestPayload req = JSONHelper::parse_request(input_json);
    std::string result = engine.process_request(req);
    std::cout << result << "\n";
    std::cout.flush();
    return 0;
}
