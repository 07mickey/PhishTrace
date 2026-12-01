#ifndef PHISHTRACE_URL_PARSER_H
#define PHISHTRACE_URL_PARSER_H

#include <string>
#include <vector>

namespace phishtrace {

/**
 * @brief Structured representation of decomposed URL components.
 */
struct ParsedURL {
    std::string original_url;
    std::string scheme;             // http, https, ftp, etc.
    std::string userinfo;           // user:pass if present
    std::string host;               // full hostname (e.g. login.paypal.com)
    std::string port;               // port string if present
    std::string path;               // path component (e.g. /myaccount/verify)
    std::string decoded_path;       // percent-decoded path (e.g. /login from /%6c%6f%67%69%6e)
    std::string query;              // query string (without '?')
    std::string decoded_query;      // percent-decoded query string
    std::string fragment;           // anchor fragment (without '#')
    
    std::string registered_domain;  // base domain (e.g. paypal.com or paypa1.com)
    std::string domain_label;       // primary brand label (e.g. paypal from paypal.com)
    std::vector<std::string> subdomains; // subdomains split by '.'
    std::vector<std::string> path_segments; // path tokens split by '/'
    std::vector<std::string> tokens; // all alphanumeric tokens from hostname, path, query

    // Advanced IDN, Punycode, Network & Obfuscation features
    bool is_punycode = false;            // true if host contains "xn--"
    std::string unicode_host;            // RFC 3492 decoded Unicode host representation
    std::string homoglyph_ascii_host;    // Visual confusable skeleton mapped to ASCII (e.g. pаypal -> paypal)
    bool has_confusables = false;        // true if Cyrillic/Greek/diacritic homoglyphs were present
    bool is_ip_host = false;             // true if host is a raw IPv4 numeric address
    bool is_unusual_port = false;        // true if port is specified and not 80/443
    bool has_obfuscated_path = false;    // true if sensitive keywords were percent-encoded in path
};

/**
 * @brief High-efficiency URL parser and normalizer.
 * Decomposes raw URLs without external library dependencies.
 */
class URLParser {
public:
    /**
     * @brief Parse a raw URL into its components.
     * @param raw_url The input URL string.
     * @return ParsedURL struct with parsed and normalized parts.
     */
    static ParsedURL parse(const std::string& raw_url);

    /**
     * @brief Normalize a hostname (lowercase, strip trailing dot, strip www.).
     */
    static std::string normalize_hostname(const std::string& raw_host);

    /**
     * @brief Safely decode percent-encoded (%HH) sequences in a string according to RFC 3986.
     * Single-pass execution protects against double-decoding vulnerabilities.
     * Boundary checking guards against buffer overflows and malformed hex sequences.
     *
     * @param input The input string containing potential percent-encoded octets.
     * @param decode_reserved If false, preserves structural delimiters (like '/', '?', '#', '&', '=') as %HH.
     * @return Decoded string with malformed or incomplete sequences preserved safely.
     */
    static std::string percent_decode(const std::string& input, bool decode_reserved = true);

    /**
     * @brief Extract alphanumeric tokens separated by '.', '-', '_', '/', '?', '&', '=', '%'.
     */
    static std::vector<std::string> extract_tokens(const std::string& text);

    /**
     * @brief Extract the primary domain label (e.g., 'paypal' from 'sub.paypal.co.uk' or 'paypa1.com').
     */
    static std::string extract_domain_label(const std::string& hostname);

    /**
     * @brief Check if a hostname string is a raw IPv4 address.
     */
    static bool is_ip_address(const std::string& host);

    /**
     * @brief Check if port is specified and non-standard for web traffic (not 80 or 443).
     */
    static bool is_unusual_port(const std::string& port);

    /**
     * @brief Check if hostname contains an RFC 3492 Punycode label ("xn--").
     */
    static bool is_punycode_host(const std::string& host);

    /**
     * @brief Decode RFC 3492 Punycode hostname into UTF-8 representation using standard platform APIs.
     */
    static std::string punycode_to_utf8(const std::string& punycode_host);

    /**
     * @brief Map Unicode / Punycode visual confusables (Cyrillic, Greek, diacritics) to ASCII skeleton.
     */
    static std::string normalize_homoglyphs(const std::string& host, bool& is_puny, bool& has_confusables);

    /**
     * @brief To lowercase conversion helper.
     */
    static std::string to_lower(const std::string& str);

    /**
     * @brief Trim leading and trailing whitespace.
     */
    static std::string trim(const std::string& str);
};

} // namespace phishtrace

#endif // PHISHTRACE_URL_PARSER_H
