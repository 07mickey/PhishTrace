/**
 * @file trie.h
 * @brief Trie (Prefix Tree) implementation for high-throughput pattern matching.
 *
 * Algorithm Complexity Documentation:
 * -------------------------------------------------------------
 * Insertion:
 *   - Time Complexity:  O(m), where m is the length of the pattern being inserted.
 *   - Space Complexity: O(m) new nodes in worst-case when no prefix is shared.
 *
 * Search (Exact):
 *   - Time Complexity:  O(m), traversing exactly m edges down the tree.
 *   - Space Complexity: O(1) auxiliary space.
 *
 * Search (Substrings / Sliding Window):
 *   - Time Complexity:  O(L * m_max), where L is the text length and m_max is the maximum
 *                       depth of the Trie. Each starting position advances until a mismatch.
 *   - Space Complexity: O(k) auxiliary space, where k is the number of reported matches.
 *
 * Overall Trie Storage:
 *   - Space Complexity: O(N * |Sigma|), where N is the total number of characters across
 *                       all configured patterns and |Sigma| is the alphabet branching factor.
 *                       Implemented via std::unordered_map to minimize unused pointer overhead.
 * -------------------------------------------------------------
 */

#ifndef PHISHTRACE_TRIE_H
#define PHISHTRACE_TRIE_H

#include <string>
#include <vector>
#include <memory>
#include <unordered_map>
#include "url_parser.h"

namespace phishtrace {

/**
 * @brief Record representing a matched suspicious pattern.
 */
struct PatternMatch {
    std::string pattern;        // The matched pattern string (e.g., "login")
    std::string component;      // URL component ("hostname", "path", "query", etc.)
    size_t start_pos;           // 0-indexed start offset within component
    size_t length;              // Length of matched pattern
    std::string category;      // Pattern classification (e.g., "credential", "urgency")
    double weight;              // Configured threat weight [0.0, 1.0]
};

/**
 * @brief Internal node structure of the Trie.
 */
class TrieNode {
public:
    std::unordered_map<char, std::unique_ptr<TrieNode>> children;
    bool is_terminal = false;
    std::string pattern;
    std::string category;
    double weight = 0.0;

    TrieNode() = default;
};

/**
 * @brief Trie Data Structure optimized for Phishing Pattern Detection.
 */
class Trie {
public:
    Trie();
    ~Trie() = default;

    // Prevent inadvertent slicing/copying
    Trie(const Trie&) = delete;
    Trie& operator=(const Trie&) = delete;
    Trie(Trie&&) noexcept = default;
    Trie& operator=(Trie&&) noexcept = default;

    /**
     * @brief Insert a pattern into the Trie.
     * @param pattern Pattern string to insert (case-insensitive).
     * @param category Classification category (e.g., "credential", "financial").
     * @param weight Threat significance weight (default: 1.0).
     * @return true if newly inserted, false if pattern already existed.
     *
     * Time Complexity: O(m) where m = pattern.length()
     * Space Complexity: O(m) worst-case new nodes
     */
    bool insert(const std::string& pattern, const std::string& category = "general", double weight = 1.0);

    /**
     * @brief Search for exact existence of a pattern in the Trie.
     * @param pattern Pattern string to search.
     * @return true if pattern is present as a terminal word, false otherwise.
     *
     * Time Complexity: O(m) where m = pattern.length()
     * Space Complexity: O(1)
     */
    bool search_exact(const std::string& pattern) const;

    /**
     * @brief Check whether any pattern in the Trie starts with a given prefix.
     * @param prefix String prefix to check.
     * @return true if prefix exists in the Trie.
     *
     * Time Complexity: O(p) where p = prefix.length()
     */
    bool starts_with(const std::string& prefix) const;

    /**
     * @brief Search for all configured Trie patterns appearing in a given text string.
     * @param text The input string to scan (e.g. URL path or hostname).
     * @param component_name The identifier of the URL component being inspected.
     * @return Vector of PatternMatch structures.
     *
     * Time Complexity: O(L * m_max) where L = text.length(), m_max = max pattern depth.
     */
    std::vector<PatternMatch> search_substrings(const std::string& text,
                                               const std::string& component_name = "general") const;

    /**
     * @brief Scan all components of a ParsedURL (host, path, query) and collect matches.
     * @param parsed The ParsedURL object.
     * @return Vector of PatternMatch structures with accurate component labels.
     */
    std::vector<PatternMatch> scan_url(const ParsedURL& parsed) const;

    /**
     * @brief Load patterns from a configuration or text file.
     * @param filepath Path to pattern file.
     * @return Number of patterns successfully loaded.
     */
    size_t load_from_file(const std::string& filepath);

    /**
     * @brief Clear all nodes and reset Trie.
     */
    void clear();

    /**
     * @brief Get total number of patterns stored in the Trie.
     */
    size_t size() const { return pattern_count_; }

    /**
     * @brief Get total node count in the Trie.
     */
    size_t node_count() const { return node_count_; }

private:
    std::unique_ptr<TrieNode> root_;
    size_t pattern_count_ = 0;
    size_t node_count_ = 1; // Root node
};

} // namespace phishtrace

#endif // PHISHTRACE_TRIE_H
