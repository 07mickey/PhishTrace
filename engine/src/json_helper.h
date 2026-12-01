#ifndef PHISHTRACE_JSON_HELPER_H
#define PHISHTRACE_JSON_HELPER_H

#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include "trie.h"
#include "hash_lookup.h"
#include "edit_distance.h"
#include "url_parser.h"

namespace phishtrace {

/**
 * @brief Parsed representation of a phish_request_v1 JSON payload.
 */
struct RequestPayload {
    std::string schema_version = "1.0";
    std::string request_id;
    bool has_request_id = false;
    std::string url;
    std::string hostname;
    std::string path;
    std::string query;
    int timeout_ms = 1500;
    int version = 4;
};

class JSONHelper {
public:
    static std::string escape_string(const std::string& input) {
        std::ostringstream ss;
        for (char c : input) {
            switch (c) {
                case '"':  ss << "\\\""; break;
                case '\\': ss << "\\\\"; break;
                case '\b': ss << "\\b";  break;
                case '\f': ss << "\\f";  break;
                case '\n': ss << "\\n";  break;
                case '\r': ss << "\\r";  break;
                case '\t': ss << "\\t";  break;
                default:
                    if (static_cast<unsigned char>(c) < 0x20) {
                        ss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                    } else {
                        ss << c;
                    }
                    break;
            }
        }
        return ss.str();
    }

    /**
     * @brief Safely unescape a JSON string literal.
     */
    static std::string unescape_string(const std::string& input) {
        std::string result;
        result.reserve(input.length());
        size_t i = 0;
        size_t len = input.length();
        while (i < len) {
            if (input[i] == '\\' && i + 1 < len) {
                char next = input[i + 1];
                switch (next) {
                    case '"':  result.push_back('"');  i += 2; break;
                    case '\\': result.push_back('\\'); i += 2; break;
                    case '/':  result.push_back('/');  i += 2; break;
                    case 'b':  result.push_back('\b'); i += 2; break;
                    case 'f':  result.push_back('\f'); i += 2; break;
                    case 'n':  result.push_back('\n'); i += 2; break;
                    case 'r':  result.push_back('\r'); i += 2; break;
                    case 't':  result.push_back('\t'); i += 2; break;
                    case 'u':
                        if (i + 5 < len) {
                            try {
                                std::string hex_str = input.substr(i + 2, 4);
                                int cp = std::stoi(hex_str, nullptr, 16);
                                if (cp <= 0x7F) {
                                    result.push_back(static_cast<char>(cp));
                                } else {
                                    result.push_back('?');
                                }
                            } catch (...) {
                                result.push_back('?');
                            }
                            i += 6;
                        } else {
                            i += 2;
                        }
                        break;
                    default:
                        result.push_back(next);
                        i += 2;
                        break;
                }
            } else {
                result.push_back(input[i]);
                i++;
            }
        }
        return result;
    }

    /**
     * @brief Extract a string field from a JSON object.
     */
    static std::string extract_field(const std::string& json, const std::string& field_name, bool* is_null = nullptr) {
        if (is_null) *is_null = false;
        std::string pattern = "\"" + field_name + "\"";
        size_t pos = json.find(pattern);
        if (pos == std::string::npos) return "";

        size_t colon = json.find(':', pos + pattern.length());
        if (colon == std::string::npos) return "";

        size_t val_start = json.find_first_not_of(" \t\r\n", colon + 1);
        if (val_start == std::string::npos) return "";

        if (json.compare(val_start, 4, "null") == 0) {
            if (is_null) *is_null = true;
            return "";
        }

        if (json[val_start] == '"') {
            size_t i = val_start + 1;
            while (i < json.length()) {
                if (json[i] == '\\' && i + 1 < json.length()) {
                    i += 2;
                } else if (json[i] == '"') {
                    std::string raw = json.substr(val_start + 1, i - (val_start + 1));
                    return unescape_string(raw);
                } else {
                    i++;
                }
            }
            return "";
        } else {
            size_t val_end = json.find_first_of(",}\r\n \t", val_start);
            if (val_end != std::string::npos) {
                return json.substr(val_start, val_end - val_start);
            } else {
                return json.substr(val_start);
            }
        }
    }

    /**
     * @brief Parse incoming phish_request_v1 payload.
     */
    static RequestPayload parse_request(const std::string& json) {
        RequestPayload req;
        bool is_null = false;

        std::string req_id = extract_field(json, "request_id", &is_null);
        if (!is_null && !req_id.empty()) {
            req.request_id = req_id;
            req.has_request_id = true;
        }

        req.url = extract_field(json, "url");
        req.hostname = extract_field(json, "hostname");
        req.path = extract_field(json, "path");
        req.query = extract_field(json, "query");

        std::string ver = extract_field(json, "version");
        if (!ver.empty()) {
            try { req.version = std::stoi(ver); } catch (...) {}
        }

        std::string t_ms = extract_field(json, "timeout_ms");
        if (!t_ms.empty()) {
            try { req.timeout_ms = std::stoi(t_ms); } catch (...) {}
        }

        return req;
    }

    /**
     * @brief Serialize evidence strictly according to the phish_response_v1 schema.
     * Contains NO policy verdicts, NO risk scores, and NO decision reasons.
     */
    static std::string serialize_evidence_response(
        const std::string& request_id,
        bool has_request_id,
        const ParsedURL& parsed,
        const std::vector<PatternMatch>& trie_matches,
        const LookupResult& hash_result,
        const std::vector<SimilarDomainMatch>& edit_matches,
        int threshold_used,
        double execution_time_ms,
        const std::vector<std::string>& warnings = {}) {

        std::ostringstream ss;
        ss << "{\n";
        ss << "  \"schema_version\": \"1.0\",\n";
        if (has_request_id) {
            ss << "  \"request_id\": \"" << escape_string(request_id) << "\",\n";
        } else {
            ss << "  \"request_id\": null,\n";
        }
        ss << "  \"status\": \"ok\",\n";

        // Engine metadata (Required by bridge: name, version, build, execution_time_ms)
        ss << "  \"engine_metadata\": {\n";
        ss << "    \"name\": \"PhishTrace-DSA-Core\",\n";
        ss << "    \"version\": \"1.0.0\",\n";
        ss << "    \"build\": \"c++17-darwin-arm64\",\n";
        ss << "    \"execution_time_ms\": " << std::fixed << std::setprecision(3) << execution_time_ms << "\n";
        ss << "  },\n";

        // Warnings array
        ss << "  \"warnings\": [";
        for (size_t i = 0; i < warnings.size(); ++i) {
            ss << "\"" << escape_string(warnings[i]) << "\"" << (i + 1 < warnings.size() ? ", " : "");
        }
        ss << "],\n";

        // Error is strictly null on status="ok"
        ss << "  \"error\": null,\n";

        // Evidence object
        ss << "  \"evidence\": {\n";

        // 1. trie_matches: array of {pattern, category, matched_in, start_index, length}
        ss << "    \"trie_matches\": [\n";
        for (size_t i = 0; i < trie_matches.size(); ++i) {
            ss << "      {\n";
            ss << "        \"pattern\": \"" << escape_string(trie_matches[i].pattern) << "\",\n";
            ss << "        \"category\": \"" << escape_string(trie_matches[i].category) << "\",\n";
            ss << "        \"matched_in\": \"" << escape_string(trie_matches[i].component) << "\",\n";
            ss << "        \"start_index\": " << trie_matches[i].start_pos << ",\n";
            ss << "        \"length\": " << trie_matches[i].length << "\n";
            ss << "      }" << (i + 1 < trie_matches.size() ? "," : "") << "\n";
        }
        ss << "    ],\n";

        // 2. hash_table_lookup: {matched, target_type, dataset_category, matched_key}
        ss << "    \"hash_table_lookup\": {\n";
        ss << "      \"matched\": " << (hash_result.matched ? "true" : "false") << ",\n";
        if (hash_result.matched) {
            std::string ttype = hash_result.target_type.empty() ? "domain_exact" : hash_result.target_type;
            std::string cat = hash_result.dataset_category.empty() ? "known_phishing" : hash_result.dataset_category;
            std::string key = hash_result.matched_key.empty() ? hash_result.matched_indicator : hash_result.matched_key;
            ss << "      \"target_type\": \"" << escape_string(ttype) << "\",\n";
            ss << "      \"dataset_category\": \"" << escape_string(cat) << "\",\n";
            ss << "      \"matched_key\": \"" << escape_string(key) << "\"\n";
        } else {
            ss << "      \"target_type\": null,\n";
            ss << "      \"dataset_category\": null,\n";
            ss << "      \"matched_key\": null\n";
        }
        ss << "    },\n";

        // 3. levenshtein_analysis: {analyzed_domain, closest_candidate, edit_distance, similarity_ratio, threshold_used, is_typosquat_candidate}
        std::string analyzed_domain = parsed.host;
        ss << "    \"levenshtein_analysis\": {\n";
        ss << "      \"analyzed_domain\": \"" << escape_string(analyzed_domain) << "\",\n";

        if (!edit_matches.empty()) {
            const auto& em = edit_matches[0];
            ss << "      \"closest_candidate\": \"" << escape_string(em.target_brand) << "\",\n";
            ss << "      \"edit_distance\": " << em.edit_distance << ",\n";
            ss << "      \"similarity_ratio\": " << std::fixed << std::setprecision(3) << em.similarity_ratio << ",\n";
            ss << "      \"threshold_used\": " << threshold_used << ",\n";
            ss << "      \"is_typosquat_candidate\": " << (em.is_typosquat_candidate ? "true" : "false") << "\n";
        } else {
            ss << "      \"closest_candidate\": null,\n";
            ss << "      \"edit_distance\": null,\n";
            ss << "      \"similarity_ratio\": null,\n";
            ss << "      \"threshold_used\": " << threshold_used << ",\n";
            ss << "      \"is_typosquat_candidate\": false\n";
        }
        ss << "    }\n";
        ss << "  }\n";
        ss << "}";

        return ss.str();
    }

    /**
     * @brief Serialize error response conforming to phish_response_v1 schema.
     */
    static std::string serialize_error_response(
        const std::string& request_id,
        bool has_request_id,
        const std::string& error_code,
        const std::string& error_message,
        double execution_time_ms = 0.0) {

        std::ostringstream ss;
        ss << "{\n";
        ss << "  \"schema_version\": \"1.0\",\n";
        if (has_request_id) {
            ss << "  \"request_id\": \"" << escape_string(request_id) << "\",\n";
        } else {
            ss << "  \"request_id\": null,\n";
        }
        ss << "  \"status\": \"error\",\n";
        ss << "  \"engine_metadata\": {\n";
        ss << "    \"name\": \"PhishTrace-DSA-Core\",\n";
        ss << "    \"version\": \"1.0.0\",\n";
        ss << "    \"build\": \"c++17-darwin-arm64\",\n";
        ss << "    \"execution_time_ms\": " << std::fixed << std::setprecision(3) << execution_time_ms << "\n";
        ss << "  },\n";
        ss << "  \"warnings\": [],\n";
        ss << "  \"error\": {\n";
        ss << "    \"code\": \"" << escape_string(error_code) << "\",\n";
        ss << "    \"message\": \"" << escape_string(error_message) << "\"\n";
        ss << "  }\n";
        ss << "}";
        return ss.str();
    }

    /**
     * @brief Backward-compatible overload for legacy test suites.
     */
    static std::string serialize_result(
        const ParsedURL& parsed,
        int version,
        const std::vector<PatternMatch>& trie_matches,
        const LookupResult& hash_result,
        const std::vector<SimilarDomainMatch>& edit_matches,
        double execution_time_ms,
        const std::string& status = "ok",
        const std::string& error_message = "") {

        (void)version;
        if (status == "error") {
            return serialize_error_response("", false, "ERROR", error_message, execution_time_ms);
        }
        return serialize_evidence_response("", false, parsed, trie_matches, hash_result, edit_matches, 2, execution_time_ms);
    }

    static std::string serialize_result(
        const std::string& url,
        const std::string& hostname,
        int version,
        const std::vector<PatternMatch>& trie_matches,
        const LookupResult& hash_result,
        const std::vector<SimilarDomainMatch>& edit_matches,
        double execution_time_ms,
        const std::string& status = "ok",
        const std::string& error_message = "") {

        ParsedURL parsed = URLParser::parse(url);
        if (parsed.host.empty()) parsed.host = hostname;
        return serialize_result(parsed, version, trie_matches, hash_result, edit_matches, execution_time_ms, status, error_message);
    }

    static std::string serialize_error(const std::string& error_message, double execution_time_ms = 0.0) {
        return serialize_error_response("", false, "INVALID_REQUEST", error_message, execution_time_ms);
    }
};

} // namespace phishtrace

#endif // PHISHTRACE_JSON_HELPER_H
