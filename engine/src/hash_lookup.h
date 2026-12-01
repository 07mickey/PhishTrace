/**
 * @file hash_lookup.h
 * @brief Hash-Table based Known Malicious URL & Domain Threat Lookup Engine.
 *
 * Algorithm Complexity Documentation:
 * -------------------------------------------------------------
 * Insertion:
 *   - Average Time Complexity: O(1) expected under low load factor and good distribution.
 *   - Worst-case Time:         O(k) where k is bucket collision chain length (O(n) worst).
 *   - Space Complexity:        O(L) per entry where L is the indicator string length.
 *
 * Lookup:
 *   - Average Time Complexity: O(1) expected time for hash computation and bucket lookup.
 *   - Worst-case Time:         O(n) with extreme hash collision clustering.
 *   - Space Complexity:        O(1) auxiliary space.
 *
 * Multi-Level Hierarchy Lookup (Exact URL -> Full Hostname -> Parent Domain):
 *   - Time Complexity:         O(d) hash lookups where d is domain depth (typically d <= 3).
 *                              Overall remains O(1) in practical operation.
 *
 * Total Storage Space:
 *   - Space Complexity:        O(n * L_avg) where n is the number of malicious indicators
 *                              and L_avg is the average length of domain/URL strings.
 * -------------------------------------------------------------
 */

#ifndef PHISHTRACE_HASH_LOOKUP_H
#define PHISHTRACE_HASH_LOOKUP_H

#include <string>
#include <unordered_map>
#include <vector>
#include "url_parser.h"

namespace phishtrace {

/**
 * @brief Metadata record for a known malicious threat entry.
 */
struct ThreatRecord {
    std::string indicator;       // Normalized indicator (domain or URL)
    std::string target_type;     // "url_exact" or "domain_exact"
    std::string dataset_category;// "known_phishing" or "known_benign"
    std::string threat_type;     // e.g. "phishing", "credential_harvesting"
    std::string source;          // Threat intelligence feed name
    std::string date_added;      // Timestamp or date string
};

/**
 * @brief Result of a blacklist lookup operation.
 */
struct LookupResult {
    bool matched = false;
    std::string matched_indicator;
    std::string target_type;     // "url_exact", "domain_exact", or empty
    std::string dataset_category;// "known_phishing", "known_benign", or empty
    std::string matched_key;     // exact string matched (URL or domain)
    std::string match_level;     // "exact_url", "hostname", "parent_domain"
    std::string threat_type;
    std::string source;
};

/**
 * @brief High-performance Hash Table implementation for Threat Blacklist Lookups.
 * Utilizes std::hash<std::string> key hashing with std::unordered_map closed-addressing / bucket chaining.
 */
class HashLookup {
public:
    HashLookup() = default;
    ~HashLookup() = default;

    /**
     * @brief Normalizes a URL or hostname for consistent hash table key matching.
     * Rules applied:
     *   1. Strip leading and trailing whitespace
     *   2. Convert to lowercase
     *   3. Strip protocol (http://, https://, ftp://)
     *   4. Strip "www." prefix
     *   5. Strip port numbers (:80, :443, etc.)
     *   6. Strip trailing slashes
     */
    static std::string normalize_indicator(const std::string& raw_indicator);

    /**
     * @brief Insert a threat record into the hash table.
     * @param indicator The malicious domain, hostname, or URL.
     * @param threat_type Category of threat (default: "phishing").
     * @param source Source feed name (default: "blacklist").
     * @param target_type Match granularity ("url_exact" or "domain_exact").
     * @param dataset_category Category ("known_phishing" or "known_benign").
     * @return true if new entry inserted, false if already present (duplicate handled).
     *
     * Complexity: Average O(1), Worst O(n)
     */
    bool insert(const std::string& indicator,
                const std::string& threat_type = "phishing",
                const std::string& source = "local_threat_feed",
                const std::string& target_type = "",
                const std::string& dataset_category = "");

    /**
     * @brief Check whether a normalized indicator exists in the hash table.
     * @param normalized_indicator Already normalized indicator key.
     * @return Pointer to ThreatRecord if found, nullptr otherwise.
     *
     * Complexity: Average O(1), Worst O(n)
     */
    const ThreatRecord* find(const std::string& normalized_indicator) const;

    /**
     * @brief Perform multi-tier hierarchical threat lookup for a ParsedURL.
     * Hierarchy checked:
     *   1. Exact normalized URL path
     *   2. Full hostname (e.g., login.paypal.com.attacker.com)
     *   3. Parent registered domain (e.g., attacker.com)
     * @param parsed ParsedURL object.
     * @return LookupResult indicating if a match occurred and at what level.
     */
    LookupResult lookup(const ParsedURL& parsed) const;

    /**
     * @brief Perform direct threat lookup for a raw URL or domain string.
     */
    LookupResult lookup_raw(const std::string& raw_input) const;

    /**
     * @brief Load malicious threat entries from a file (CSV or plain text).
     * Format: indicator[,threat_type,source]
     * Comments starting with '#' and blank lines are ignored.
     * Duplicates are automatically deduplicated.
     * @param filepath Path to dataset file.
     * @return Number of unique records loaded.
     */
    size_t load_from_file(const std::string& filepath);

    /**
     * @brief Clear the hash table.
     */
    void clear();

    /**
     * @brief Get count of unique indicators stored.
     */
    size_t size() const { return table_.size(); }

    /**
     * @brief Get current load factor of the underlying hash table.
     */
    float load_factor() const { return table_.load_factor(); }

    /**
     * @brief Get bucket count of the hash table.
     */
    size_t bucket_count() const { return table_.bucket_count(); }

private:
    std::unordered_map<std::string, ThreatRecord> table_;
};

} // namespace phishtrace

#endif // PHISHTRACE_HASH_LOOKUP_H
