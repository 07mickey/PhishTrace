#include "hash_lookup.h"
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cctype>

namespace phishtrace {

std::string HashLookup::normalize_indicator(const std::string& raw_indicator) {
    std::string s = URLParser::trim(URLParser::to_lower(raw_indicator));
    if (s.empty()) return "";

    // Strip scheme
    if (s.rfind("http://", 0) == 0) {
        s = s.substr(7);
    } else if (s.rfind("https://", 0) == 0) {
        s = s.substr(8);
    } else if (s.rfind("ftp://", 0) == 0) {
        s = s.substr(6);
    }

    // Strip www. prefix
    if (s.rfind("www.", 0) == 0) {
        s = s.substr(4);
    }

    // Strip trailing slashes
    while (!s.empty() && s.back() == '/') {
        s.pop_back();
    }

    // Strip port if within host part before any slash
    size_t slash_pos = s.find('/');
    std::string host_part = (slash_pos == std::string::npos) ? s : s.substr(0, slash_pos);
    std::string path_part = (slash_pos == std::string::npos) ? "" : s.substr(slash_pos);

    size_t colon_pos = host_part.find(':');
    if (colon_pos != std::string::npos) {
        host_part = host_part.substr(0, colon_pos);
    }

    return host_part + path_part;
}

void HashLookup::clear() {
    table_.clear();
}

bool HashLookup::insert(const std::string& indicator,
                        const std::string& threat_type,
                        const std::string& source,
                        const std::string& target_type,
                        const std::string& dataset_category) {
    std::string trimmed = URLParser::trim(indicator);
    if (trimmed.empty()) return false;
    std::string norm = normalize_indicator(trimmed);
    if (norm.empty()) return false;

    // Deduce target_type if empty
    std::string deduced_target = target_type;
    if (deduced_target.empty()) {
        if (trimmed.find("://") != std::string::npos || trimmed.find('/') != std::string::npos) {
            deduced_target = "url_exact";
        } else {
            deduced_target = "domain_exact";
        }
    }

    // Deduce dataset_category if empty
    std::string deduced_cat = dataset_category;
    if (deduced_cat.empty()) {
        if (threat_type == "known_benign" || threat_type == "benign") {
            deduced_cat = "known_benign";
        } else {
            deduced_cat = "known_phishing";
        }
    }

    auto it = table_.find(norm);
    if (it != table_.end()) {
        if (it->second.threat_type == "phishing" && threat_type != "phishing") {
            it->second.threat_type = threat_type;
        }
        return false;
    }

    ThreatRecord record;
    record.indicator = trimmed;
    record.target_type = deduced_target;
    record.dataset_category = deduced_cat;
    record.threat_type = threat_type.empty() ? "phishing" : threat_type;
    record.source = source.empty() ? "threat_feed" : source;
    record.date_added = "2026-10-27";

    table_.emplace(norm, std::move(record));
    return true;
}

const ThreatRecord* HashLookup::find(const std::string& normalized_indicator) const {
    auto it = table_.find(normalized_indicator);
    if (it != table_.end()) {
        return &(it->second);
    }
    return nullptr;
}

LookupResult HashLookup::lookup(const ParsedURL& parsed) const {
    LookupResult result;

    if (table_.empty()) {
        return result;
    }

    // 1. Check exact canonical URL
    if (!parsed.original_url.empty()) {
        std::string norm_orig = normalize_indicator(parsed.original_url);
        const ThreatRecord* rec = find(norm_orig);
        if (rec != nullptr && rec->target_type == "url_exact") {
            result.matched = true;
            result.matched_indicator = rec->indicator;
            result.target_type = "url_exact";
            result.dataset_category = rec->dataset_category;
            result.matched_key = rec->indicator;
            result.match_level = "exact_url";
            result.threat_type = rec->threat_type;
            result.source = rec->source;
            return result;
        }
    }

    // 1b. Check exact normalized URL path (host + path)
    std::string full_target = parsed.host;
    if (!parsed.path.empty() && parsed.path != "/") {
        full_target += parsed.path;
    }
    std::string norm_full = normalize_indicator(full_target);
    const ThreatRecord* rec = find(norm_full);
    if (rec != nullptr && (rec->target_type == "url_exact" || rec->indicator.find('/') != std::string::npos)) {
        result.matched = true;
        result.matched_indicator = rec->indicator;
        result.target_type = "url_exact";
        result.dataset_category = rec->dataset_category;
        result.matched_key = rec->indicator;
        result.match_level = "exact_url";
        result.threat_type = rec->threat_type;
        result.source = rec->source;
        return result;
    }

    // 2. Check full hostname (e.g. phishing-domain.test or auth.internal-service.test)
    std::string norm_host = normalize_indicator(parsed.host);
    rec = find(norm_host);
    if (rec != nullptr && rec->target_type == "domain_exact") {
        result.matched = true;
        result.matched_indicator = rec->indicator;
        result.target_type = "domain_exact";
        result.dataset_category = rec->dataset_category;
        result.matched_key = rec->indicator;
        result.match_level = "hostname";
        result.threat_type = rec->threat_type;
        result.source = rec->source;
        return result;
    }

    // 2b. Check Unicode host if different
    if (!parsed.unicode_host.empty() && parsed.unicode_host != parsed.host) {
        std::string norm_uni = normalize_indicator(parsed.unicode_host);
        rec = find(norm_uni);
        if (rec != nullptr && rec->target_type == "domain_exact") {
            result.matched = true;
            result.matched_indicator = rec->indicator;
            result.target_type = "domain_exact";
            result.dataset_category = rec->dataset_category;
            result.matched_key = rec->indicator;
            result.match_level = "unicode_host";
            result.threat_type = rec->threat_type;
            result.source = rec->source;
            return result;
        }
    }

    // 2c. Check homoglyph ASCII host if different
    if (!parsed.homoglyph_ascii_host.empty() && parsed.homoglyph_ascii_host != parsed.host) {
        std::string norm_homo = normalize_indicator(parsed.homoglyph_ascii_host);
        rec = find(norm_homo);
        if (rec != nullptr && rec->target_type == "domain_exact") {
            result.matched = true;
            result.matched_indicator = rec->indicator;
            result.target_type = "domain_exact";
            result.dataset_category = rec->dataset_category;
            result.matched_key = rec->indicator;
            result.match_level = "homoglyph_host";
            result.threat_type = rec->threat_type;
            result.source = rec->source;
            return result;
        }
    }

    // 3. Check registered / parent domain (e.g. attacker-c2.net for login.chase.attacker-c2.net)
    if (!parsed.registered_domain.empty() && parsed.registered_domain != parsed.host) {
        std::string norm_parent = normalize_indicator(parsed.registered_domain);
        rec = find(norm_parent);
        if (rec != nullptr && rec->target_type == "domain_exact") {
            result.matched = true;
            result.matched_indicator = rec->indicator;
            result.target_type = "domain_exact";
            result.dataset_category = rec->dataset_category;
            result.matched_key = rec->indicator;
            result.match_level = "parent_domain";
            result.threat_type = rec->threat_type;
            result.source = rec->source;
            return result;
        }
    }

    // Also check norm_full or norm_host against any remaining records
    rec = find(norm_full);
    if (rec != nullptr) {
        result.matched = true;
        result.matched_indicator = rec->indicator;
        result.target_type = rec->target_type;
        result.dataset_category = rec->dataset_category;
        result.matched_key = rec->indicator;
        result.match_level = (rec->target_type == "url_exact") ? "exact_url" : "hostname";
        result.threat_type = rec->threat_type;
        result.source = rec->source;
        return result;
    }

    rec = find(norm_host);
    if (rec != nullptr) {
        result.matched = true;
        result.matched_indicator = rec->indicator;
        result.target_type = "domain_exact";
        result.dataset_category = rec->dataset_category;
        result.matched_key = rec->indicator;
        result.match_level = "hostname";
        result.threat_type = rec->threat_type;
        result.source = rec->source;
        return result;
    }

    // Critical fix: Always return explicit non-match result on negative lookup
    return result;
}

LookupResult HashLookup::lookup_raw(const std::string& raw_input) const {
    ParsedURL parsed = URLParser::parse(raw_input);
    return lookup(parsed);
}

size_t HashLookup::load_from_file(const std::string& filepath) {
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
            if (line.rfind("indicator_id,", 0) == 0) {
                is_synthetic_csv = true;
                continue; // Skip CSV header row
            }
        }

        if (is_synthetic_csv) {
            // Synthetic CSV format: indicator_id,indicator_type,indicator_value,dataset_category,notes
            std::stringstream ss(line);
            std::string id, ind_type, ind_val, cat, notes;
            if (std::getline(ss, id, ',') &&
                std::getline(ss, ind_type, ',') &&
                std::getline(ss, ind_val, ',') &&
                std::getline(ss, cat, ',')) {
                id = URLParser::trim(id);
                ind_type = URLParser::trim(ind_type);
                ind_val = URLParser::trim(ind_val);
                cat = URLParser::trim(cat);
                if (insert(ind_val, cat, id, ind_type, cat)) {
                    loaded++;
                }
            }
        } else {
            // Legacy format: indicator[,threat_type,source]
            std::stringstream ss(line);
            std::string indicator, threat_type = "phishing", source = "local_feed";
            if (std::getline(ss, indicator, ',')) {
                indicator = URLParser::trim(indicator);
                if (std::getline(ss, threat_type, ',')) {
                    threat_type = URLParser::trim(threat_type);
                    if (std::getline(ss, source, ',')) {
                        source = URLParser::trim(source);
                    }
                }
                if (insert(indicator, threat_type, source)) {
                    loaded++;
                }
            }
        }
    }
    return loaded;
}

} // namespace phishtrace
