#include "edit_distance.h"
#include <algorithm>
#include <fstream>
#include <sstream>
#include <cmath>

namespace phishtrace {

EditDistanceEngine::EditDistanceEngine() = default;

void EditDistanceEngine::clear() {
    reference_brands_.clear();
}

void EditDistanceEngine::add_reference_brand(const std::string& brand_token,
                                            const std::string& legitimate_domain) {
    ReferenceBrand b;
    b.brand_token = URLParser::to_lower(URLParser::trim(brand_token));
    b.legitimate_domain = URLParser::normalize_hostname(legitimate_domain);
    if (!b.brand_token.empty() && !b.legitimate_domain.empty()) {
        reference_brands_.push_back(b);
    }
}

int EditDistanceEngine::compute_distance(const std::string& s1, const std::string& s2) {
    if (s1 == s2) return 0;
    if (s1.empty()) return static_cast<int>(s2.length());
    if (s2.empty()) return static_cast<int>(s1.length());

    size_t m = s1.length();
    size_t n = s2.length();

    // 2D DP matrix for Optimal String Alignment (Restricted Damerau-Levenshtein)
    std::vector<std::vector<int>> d(m + 1, std::vector<int>(n + 1, 0));

    for (size_t i = 0; i <= m; ++i) {
        d[i][0] = static_cast<int>(i);
    }
    for (size_t j = 0; j <= n; ++j) {
        d[0][j] = static_cast<int>(j);
    }

    for (size_t i = 1; i <= m; ++i) {
        for (size_t j = 1; j <= n; ++j) {
            int cost = (s1[i - 1] == s2[j - 1]) ? 0 : 1;
            int deletion     = d[i - 1][j] + 1;
            int insertion    = d[i][j - 1] + 1;
            int substitution = d[i - 1][j - 1] + cost;

            d[i][j] = std::min({deletion, insertion, substitution});

            // Adjacent character transposition (Restricted Damerau-Levenshtein / OSA)
            if (i > 1 && j > 1 && s1[i - 1] == s2[j - 2] && s1[i - 2] == s2[j - 1]) {
                d[i][j] = std::min(d[i][j], d[i - 2][j - 2] + 1);
            }
        }
    }

    return d[m][n];
}

double EditDistanceEngine::compute_similarity(const std::string& s1, const std::string& s2) {
    if (s1 == s2) return 1.0;
    size_t max_len = std::max(s1.length(), s2.length());
    if (max_len == 0) return 1.0;

    int dist = compute_distance(s1, s2);
    double sim = 1.0 - (static_cast<double>(dist) / static_cast<double>(max_len));
    return std::max(0.0, std::min(1.0, sim));
}

size_t EditDistanceEngine::load_reference_brands(const std::string& filepath) {
    std::ifstream file(filepath);
    if (!file.is_open()) return 0;

    size_t loaded = 0;
    std::string line;
    bool checked_header = false;
    bool is_synthetic_csv = false;

    while (std::getline(file, line)) {
        line = URLParser::trim(line);
        if (line.empty() || line[0] == '#') continue;

        if (!checked_header) {
            checked_header = true;
            if (line.rfind("domain_id,", 0) == 0) {
                is_synthetic_csv = true;
                continue;
            }
        }

        if (is_synthetic_csv) {
            // Synthetic CSV format: domain_id,reference_domain,brand_name,registrable_label,sector,notes
            std::stringstream ss(line);
            std::string id, ref_domain, brand, reg_label, sector, notes;
            if (std::getline(ss, id, ',') &&
                std::getline(ss, ref_domain, ',') &&
                std::getline(ss, brand, ',') &&
                std::getline(ss, reg_label, ',')) {
                brand = URLParser::trim(brand);
                ref_domain = URLParser::trim(ref_domain);
                if (!brand.empty() && !ref_domain.empty()) {
                    add_reference_brand(brand, ref_domain);
                    loaded++;
                }
            }
        } else {
            // Legacy format: brand_token,legitimate_domain
            std::stringstream ss(line);
            std::string token, domain;
            if (std::getline(ss, token, ',')) {
                token = URLParser::trim(token);
                if (std::getline(ss, domain, ',')) {
                    domain = URLParser::trim(domain);
                } else {
                    domain = token + ".com"; // Default fallback
                }

                if (!token.empty() && !domain.empty()) {
                    add_reference_brand(token, domain);
                    loaded++;
                }
            }
        }
    }
    return loaded;
}

std::vector<SimilarDomainMatch> EditDistanceEngine::detect_lookalikes(const ParsedURL& parsed,
                                                                     int max_distance) const {
    std::vector<SimilarDomainMatch> matches;
    if (parsed.host.empty() || reference_brands_.empty()) return matches;

    std::string host_norm = URLParser::normalize_hostname(parsed.host);

    // Extract all candidate tokens from the domain
    std::vector<std::string> candidate_tokens;
    if (!parsed.domain_label.empty()) {
        candidate_tokens.push_back(parsed.domain_label);
    }
    for (const auto& sub : parsed.subdomains) {
        candidate_tokens.push_back(sub);
    }

    // Homoglyph tokens if present
    if (!parsed.homoglyph_ascii_host.empty() && parsed.homoglyph_ascii_host != parsed.host) {
        std::string homo_label = URLParser::extract_domain_label(parsed.homoglyph_ascii_host);
        if (!homo_label.empty()) {
            candidate_tokens.push_back(homo_label);
        }
        auto htokens = URLParser::extract_tokens(parsed.homoglyph_ascii_host);
        for (const auto& ht : htokens) {
            candidate_tokens.push_back(ht);
        }
    }

    // Split hyphen-delimited segments
    std::vector<std::string> expanded_tokens = candidate_tokens;
    for (const auto& tok : candidate_tokens) {
        size_t start = 0;
        size_t dash = tok.find('-');
        while (dash != std::string::npos) {
            std::string subpart = tok.substr(start, dash - start);
            if (subpart.length() >= 3) {
                expanded_tokens.push_back(subpart);
            }
            start = dash + 1;
            dash = tok.find('-', start);
        }
        std::string lastpart = tok.substr(start);
        if (lastpart.length() >= 3) {
            expanded_tokens.push_back(lastpart);
        }
    }

    // Deduplicate candidate tokens
    std::vector<std::string> unique_tokens;
    for (const auto& t : expanded_tokens) {
        if (t.length() >= 3 && std::find(unique_tokens.begin(), unique_tokens.end(), t) == unique_tokens.end()) {
            unique_tokens.push_back(t);
        }
    }

    // Find the globally closest candidate brand
    SimilarDomainMatch best_match;
    int best_distance = 9999;
    bool found_any = false;

    for (const auto& ref : reference_brands_) {
        // Safety Rule 1: Authentic Reference Brand Identity Check
        // If domain is the authentic brand domain (or exact subdomain of it)
        bool is_authentic = (host_norm == ref.legitimate_domain ||
            (host_norm.length() > ref.legitimate_domain.length() &&
             host_norm.rfind("." + ref.legitimate_domain) == (host_norm.length() - ref.legitimate_domain.length() - 1)));

        if (is_authentic) {
            // Distance 0 match against authentic brand identity: NOT a typosquat lookalike
            SimilarDomainMatch authentic_match;
            authentic_match.target_brand = ref.brand_token;
            authentic_match.legitimate_domain = ref.legitimate_domain;
            authentic_match.tested_token = parsed.domain_label.empty() ? ref.brand_token : parsed.domain_label;
            authentic_match.edit_distance = 0;
            authentic_match.similarity_ratio = 1.0;
            authentic_match.match_type = "authentic_brand";
            authentic_match.is_typosquat_candidate = false;

            matches.clear();
            matches.push_back(authentic_match);
            return matches;
        }

        // Compare unique tokens against ref.brand_token
        for (const auto& token : unique_tokens) {
            int dist = compute_distance(token, ref.brand_token);
            size_t max_len = std::max(token.length(), ref.brand_token.length());
            double sim = 1.0 - (static_cast<double>(dist) / static_cast<double>(max_len));

            if (dist == 0) {
                // If it is the full domain label matching reference brand
                if (token == parsed.domain_label) {
                    SimilarDomainMatch m;
                    m.target_brand = ref.brand_token;
                    m.legitimate_domain = ref.legitimate_domain;
                    m.tested_token = token;
                    m.edit_distance = 0;
                    m.similarity_ratio = 1.0;
                    m.match_type = "authentic_brand";
                    m.is_typosquat_candidate = false;

                    best_match = m;
                    best_distance = 0;
                    found_any = true;
                    break;
                }

                // Subdomain spoofing on an untrusted domain (e.g. paypal.attacker.org)
                bool is_sub = (std::find(parsed.subdomains.begin(), parsed.subdomains.end(), token) != parsed.subdomains.end());
                if (is_sub) {
                    SimilarDomainMatch m;
                    m.target_brand = ref.brand_token;
                    m.legitimate_domain = ref.legitimate_domain;
                    m.tested_token = token;
                    m.edit_distance = 0;
                    m.similarity_ratio = 1.0;
                    m.match_type = (parsed.is_punycode || parsed.has_confusables) ? "punycode_homograph_spoofing" : "subdomain_spoofing";
                    m.is_typosquat_candidate = false; // edit_distance == 0 is NOT typosquat

                    best_match = m;
                    best_distance = 0;
                    found_any = true;
                    break;
                }
                // Compound hyphen token (e.g. novacredit in novacredit-portal) is a Trie brand match, not a lookalike
            } else if (dist <= max_distance && sim >= 0.60) {
                if (dist < best_distance) {
                    best_distance = dist;
                    best_match.target_brand = ref.brand_token;
                    best_match.legitimate_domain = ref.legitimate_domain;
                    best_match.tested_token = token;
                    best_match.edit_distance = dist;
                    best_match.similarity_ratio = sim;
                    best_match.match_type = (parsed.is_punycode || parsed.has_confusables) ? "punycode_typosquatting" : "typosquatting_lookalike";
                    best_match.is_typosquat_candidate = true; // 1 <= dist <= max_distance
                    found_any = true;
                }
            }
        }
    }

    if (found_any) {
        matches.push_back(best_match);
    }

    return matches;
}

std::vector<SimilarDomainMatch> EditDistanceEngine::detect_lookalikes_raw(const std::string& hostname,
                                                                        int max_distance) const {
    ParsedURL parsed = URLParser::parse(hostname);
    return detect_lookalikes(parsed, max_distance);
}

} // namespace phishtrace
