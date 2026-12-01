#include "trie.h"
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <unordered_set>

namespace phishtrace {

Trie::Trie() : root_(std::make_unique<TrieNode>()), pattern_count_(0), node_count_(1) {}

void Trie::clear() {
    root_ = std::make_unique<TrieNode>();
    pattern_count_ = 0;
    node_count_ = 1;
}

bool Trie::insert(const std::string& pattern, const std::string& category, double weight) {
    if (pattern.empty()) return false;

    std::string norm = URLParser::to_lower(URLParser::trim(pattern));
    if (norm.empty()) return false;

    TrieNode* current = root_.get();
    for (char ch : norm) {
        auto it = current->children.find(ch);
        if (it == current->children.end()) {
            auto [new_it, _] = current->children.emplace(ch, std::make_unique<TrieNode>());
            current = new_it->second.get();
            node_count_++;
        } else {
            current = it->second.get();
        }
    }

    if (!current->is_terminal) {
        current->is_terminal = true;
        current->pattern = norm;
        current->category = category;
        current->weight = weight;
        pattern_count_++;
        return true;
    } else {
        // Pattern already exists: update metadata if needed
        current->category = category;
        current->weight = weight;
        return false;
    }
}

bool Trie::search_exact(const std::string& pattern) const {
    if (pattern.empty()) return false;
    std::string norm = URLParser::to_lower(URLParser::trim(pattern));
    if (norm.empty()) return false;

    const TrieNode* current = root_.get();
    for (char ch : norm) {
        auto it = current->children.find(ch);
        if (it == current->children.end()) {
            return false;
        }
        current = it->second.get();
    }
    return current != nullptr && current->is_terminal;
}

bool Trie::starts_with(const std::string& prefix) const {
    if (prefix.empty()) return true;
    std::string norm = URLParser::to_lower(URLParser::trim(prefix));

    const TrieNode* current = root_.get();
    for (char ch : norm) {
        auto it = current->children.find(ch);
        if (it == current->children.end()) {
            return false;
        }
        current = it->second.get();
    }
    return true;
}

std::vector<PatternMatch> Trie::search_substrings(const std::string& text,
                                                 const std::string& component_name) const {
    std::vector<PatternMatch> matches;
    if (text.empty() || pattern_count_ == 0) return matches;

    std::string norm = URLParser::to_lower(text);
    size_t n = norm.length();

    for (size_t i = 0; i < n; ++i) {
        const TrieNode* current = root_.get();
        for (size_t j = i; j < n; ++j) {
            char ch = norm[j];
            auto it = current->children.find(ch);
            if (it == current->children.end()) {
                break; // No further match along this branch
            }
            current = it->second.get();
            if (current->is_terminal) {
                // Ensure boundary conditions where appropriate (alphanumeric boundary check)
                bool left_boundary = (i == 0 || !std::isalnum(static_cast<unsigned char>(norm[i - 1])));
                bool right_boundary = (j + 1 == n || !std::isalnum(static_cast<unsigned char>(norm[j + 1])));

                // If the pattern itself is alphanumeric, we prioritize word boundary matches
                // but still record substrings if length >= 4 to avoid noise.
                bool accept = true;
                if (current->pattern.length() <= 3 && !(left_boundary && right_boundary)) {
                    accept = false;
                }

                if (accept) {
                    PatternMatch match;
                    match.pattern = current->pattern;
                    match.component = component_name;
                    match.start_pos = i;
                    match.length = current->pattern.length();
                    match.category = current->category;
                    match.weight = current->weight;
                    matches.push_back(match);
                }
            }
        }
    }
    return matches;
}


std::vector<PatternMatch> Trie::scan_url(const ParsedURL& parsed) const {
    std::vector<PatternMatch> all_matches;

    // 1. Hostname (ASCII) - no whitelist suppression; report all detected keyword evidence
    if (!parsed.host.empty()) {
        auto host_matches = search_substrings(parsed.host, "hostname");
        all_matches.insert(all_matches.end(), host_matches.begin(), host_matches.end());
    }
    // Unicode host (reported as hostname component)
    if (!parsed.unicode_host.empty() && parsed.unicode_host != parsed.host) {
        auto unicode_matches = search_substrings(parsed.unicode_host, "hostname");
        all_matches.insert(all_matches.end(), unicode_matches.begin(), unicode_matches.end());
    }
    // Homoglyph ASCII host (reported as hostname component)
    if (!parsed.homoglyph_ascii_host.empty() && parsed.homoglyph_ascii_host != parsed.host) {
        auto homoglyph_matches = search_substrings(parsed.homoglyph_ascii_host, "hostname");
        all_matches.insert(all_matches.end(), homoglyph_matches.begin(), homoglyph_matches.end());
    }

    // 2. Path (reported strictly as "path" component)
    if (!parsed.path.empty() && parsed.path != "/") {
        auto path_matches = search_substrings(parsed.path, "path");
        all_matches.insert(all_matches.end(), path_matches.begin(), path_matches.end());
    }
    // Path decoded
    if (!parsed.decoded_path.empty() && parsed.decoded_path != "/" && parsed.decoded_path != parsed.path) {
        auto dec_matches = search_substrings(parsed.decoded_path, "path");
        all_matches.insert(all_matches.end(), dec_matches.begin(), dec_matches.end());
    }

    // 3. Query (reported strictly as "query" component)
    if (!parsed.query.empty()) {
        auto query_matches = search_substrings(parsed.query, "query");
        all_matches.insert(all_matches.end(), query_matches.begin(), query_matches.end());
    }
    // Query decoded
    if (!parsed.decoded_query.empty() && parsed.decoded_query != parsed.query) {
        auto dec_query_matches = search_substrings(parsed.decoded_query, "query");
        all_matches.insert(all_matches.end(), dec_query_matches.begin(), dec_query_matches.end());
    }

    // De-duplicate pattern matches per component
    std::vector<PatternMatch> unique_matches;
    for (const auto& m : all_matches) {
        bool exists = false;
        for (const auto& u : unique_matches) {
            if (u.pattern == m.pattern && u.component == m.component) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            unique_matches.push_back(m);
        }
    }

    return unique_matches;
}

static std::string normalize_trie_category(const std::string& cat) {
    std::string c = URLParser::to_lower(URLParser::trim(cat));
    if (c == "credential" || c == "credential_action") return "credential_action";
    if (c == "urgency" || c == "urgency_keyword") return "urgency_keyword";
    if (c == "security" || c == "account" || c == "financial" || c == "security_token") return "security_token";
    if (c == "brand" || c == "brand_name") return "brand_name";
    return "generic";
}

size_t Trie::load_from_file(const std::string& filepath) {
    std::ifstream file(filepath);
    if (!file.is_open()) {
        return 0;
    }

    size_t loaded = 0;
    std::string line;
    bool checked_header = false;
    bool is_synthetic_csv = false;

    while (std::getline(file, line)) {
        line = URLParser::trim(line);
        if (line.empty() || line[0] == '#') {
            continue; // Skip comments and empty lines
        }

        if (!checked_header) {
            checked_header = true;
            if (line.rfind("token_id,", 0) == 0) {
                is_synthetic_csv = true;
                continue; // Skip header
            }
        }

        if (is_synthetic_csv) {
            // Synthetic CSV format: token_id,token,category,description,notes
            std::stringstream ss(line);
            std::string id, token, category, desc, notes;
            if (std::getline(ss, id, ',') &&
                std::getline(ss, token, ',') &&
                std::getline(ss, category, ',')) {
                token = URLParser::trim(token);
                category = normalize_trie_category(category);
                if (insert(token, category, 1.0)) {
                    loaded++;
                }
            }
        } else {
            // Legacy CSV format: pattern,category,weight
            std::stringstream ss(line);
            std::string pattern, category = "generic", weight_str = "1.0";
            if (std::getline(ss, pattern, ',')) {
                pattern = URLParser::trim(pattern);
                if (std::getline(ss, category, ',')) {
                    category = normalize_trie_category(category);
                    if (std::getline(ss, weight_str, ',')) {
                        weight_str = URLParser::trim(weight_str);
                    }
                }
                double weight = 1.0;
                try {
                    weight = std::stod(weight_str);
                } catch (...) {
                    weight = 1.0;
                }

                if (insert(pattern, category, weight)) {
                    loaded++;
                }
            }
        }
    }
    return loaded;
}

} // namespace phishtrace
