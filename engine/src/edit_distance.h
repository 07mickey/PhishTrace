/**
 * @file edit_distance.h
 * @brief Levenshtein Edit Distance algorithm and Typosquatting / Lookalike Domain Detector.
 *
 * Algorithm Complexity Documentation:
 * -------------------------------------------------------------
 * Pairwise Restricted Damerau-Levenshtein / Optimal String Alignment (OSA) Distance:
 *   - Time Complexity:  O(m * n), where m = s1.length() and n = s2.length().
 *                       Requires filling a (m+1) x (n+1) dynamic programming recurrence grid.
 *   - Space Complexity: Theta(m * n) auxiliary space using a 2D matrix (m+1) x (n+1) to support
 *                       two-step lookback d[i-2][j-2] required for adjacent character transposition.
 *
 * Brand Reference Set Lookalike Search:
 *   - Time Complexity:  O(K * m * avg_n), where K is the number of target reference brands,
 *                       m is the length of the domain label under test, and avg_n is the
 *                       average brand token length.
 *   - Space Complexity: O(min(m, max_brand_len)) working memory.
 * -------------------------------------------------------------
 */

#ifndef PHISHTRACE_EDIT_DISTANCE_H
#define PHISHTRACE_EDIT_DISTANCE_H

#include <string>
#include <vector>
#include "url_parser.h"

namespace phishtrace {

/**
 * @brief Reference Brand definition.
 */
struct ReferenceBrand {
    std::string brand_token;        // e.g. "paypal" or "apexbank"
    std::string legitimate_domain;  // e.g. "paypal.com" or "apexbank.test"
    std::string registrable_label;  // e.g. "paypal" or "apexbank"
};

/**
 * @brief Result finding of a lookalike or typosquatted domain.
 */
struct SimilarDomainMatch {
    std::string target_brand;       // Legitimate brand targeted (e.g. "paypal")
    std::string legitimate_domain;  // Legitimate domain (e.g. "paypal.com")
    std::string tested_token;       // Suspicious label or token (e.g. "paypa1")
    int edit_distance = 0;          // Restricted Damerau-Levenshtein (OSA) edit distance
    double similarity_ratio = 0.0;  // 1.0 - (dist / max_len)
    std::string match_type;         // "typosquatting_lookalike", "subdomain_spoofing"
    bool is_typosquat_candidate = false; // true if 1 <= edit_distance <= threshold
};

/**
 * @brief Restricted Damerau-Levenshtein (OSA) Calculator and Brand Lookalike Analyzer.
 */
class EditDistanceEngine {
public:
    EditDistanceEngine();
    ~EditDistanceEngine() = default;

    /**
     * @brief Compute Restricted Damerau-Levenshtein (Optimal String Alignment / OSA) distance.
     * Supports insertion, deletion, substitution, and adjacent character transposition.
     * @param s1 First string.
     * @param s2 Second string.
     * @return Minimum edit distance to convert s1 into s2.
     *
     * Time Complexity:  O(m * n)
     * Space Complexity: O(m * n)
     */
    static int compute_distance(const std::string& s1, const std::string& s2);

    /**
     * @brief Compute similarity ratio [0.0 to 1.0] between two strings.
     * Ratio = 1.0 - (edit_distance / max(len1, len2)).
     */
    static double compute_similarity(const std::string& s1, const std::string& s2);

    /**
     * @brief Add a reference brand to the monitored brand set.
     * @param brand_token Brand keyword (e.g. "paypal").
     * @param legitimate_domain Legitimate root domain (e.g. "paypal.com").
     */
    void add_reference_brand(const std::string& brand_token, const std::string& legitimate_domain);

    /**
     * @brief Load reference brands from a configuration file.
     * Format: brand_token,legitimate_domain
     * @param filepath File path.
     * @return Number of brands loaded.
     */
    size_t load_reference_brands(const std::string& filepath);

    /**
     * @brief Analyze a ParsedURL for lookalike domain impersonation against reference brands.
     * Applies safety constraints:
     *   - If the domain matches the legitimate domain, distance 0 is NOT flagged as lookalike.
     *   - Only flags when 0 < distance <= max_distance_threshold (typosquatting) OR
     *     distance == 0 on an attacker-owned subdomain (brand spoofing).
     *   - Skips comparison tokens with length <= 2 to avoid noise.
     * @param parsed ParsedURL object.
     * @param max_distance Maximum edit distance threshold (default: 2).
     * @return Vector of SimilarDomainMatch records.
     */
    std::vector<SimilarDomainMatch> detect_lookalikes(const ParsedURL& parsed,
                                                     int max_distance = 2) const;

    /**
     * @brief Analyze a raw hostname or domain string.
     */
    std::vector<SimilarDomainMatch> detect_lookalikes_raw(const std::string& hostname,
                                                         int max_distance = 2) const;

    /**
     * @brief Get list of registered reference brands.
     */
    const std::vector<ReferenceBrand>& get_reference_brands() const { return reference_brands_; }

    /**
     * @brief Clear all registered reference brands.
     */
    void clear();

    /**
     * @brief Number of reference brands loaded.
     */
    size_t size() const { return reference_brands_.size(); }

private:
    std::vector<ReferenceBrand> reference_brands_;
};

} // namespace phishtrace

#endif // PHISHTRACE_EDIT_DISTANCE_H
