#include "url_parser.h"
#include <algorithm>
#include <cctype>
#include <sstream>
#include <cstdint>

namespace phishtrace {

std::string URLParser::trim(const std::string& str) {
    size_t first = str.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    size_t last = str.find_last_not_of(" \t\r\n");
    return str.substr(first, (last - first + 1));
}

std::string URLParser::to_lower(const std::string& str) {
    std::string result = str;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return result;
}

static bool is_hex_digit(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int hex_char_to_int(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string URLParser::percent_decode(const std::string& input, bool decode_reserved) {
    std::string result;
    result.reserve(input.length());

    size_t i = 0;
    size_t len = input.length();

    while (i < len) {
        if (input[i] == '%') {
            // Boundary guard: ensure at least 2 characters exist after '%'
            if (i + 2 < len && is_hex_digit(input[i + 1]) && is_hex_digit(input[i + 2])) {
                int h1 = hex_char_to_int(input[i + 1]);
                int h2 = hex_char_to_int(input[i + 2]);
                int byte_val = (h1 << 4) | h2;

                // Check for reserved URL characters if decode_reserved is false
                bool is_reserved = (byte_val == '/' || byte_val == '?' || byte_val == '#' ||
                                    byte_val == '&' || byte_val == '=' || byte_val == ':' ||
                                    byte_val == '@' || byte_val == '[' || byte_val == ']' ||
                                    byte_val == '.' || byte_val == '\\');

                if (!decode_reserved && is_reserved) {
                    // Preserve as %HH to protect URL structural parsing
                    result.push_back('%');
                    result.push_back(input[i + 1]);
                    result.push_back(input[i + 2]);
                } else if (byte_val == 0) {
                    // Guard against null-byte injection: replace with space
                    result.push_back(' ');
                } else {
                    result.push_back(static_cast<char>(byte_val));
                }
                // Single-pass increment by 3: prevents double-decoding (e.g. %256c -> %6c)
                i += 3;
            } else {
                // Malformed or truncated hex sequence (e.g., "%", "%6", "%ZZ", "100%")
                // Safely preserve '%' literally without crashing or throwing
                result.push_back('%');
                i++;
            }
        } else {
            result.push_back(input[i]);
            i++;
        }
    }

    return result;
}

std::string URLParser::normalize_hostname(const std::string& raw_host) {
    std::string host = trim(to_lower(percent_decode(raw_host, false)));
    
    // Remove protocol prefix if still attached
    if (host.rfind("http://", 0) == 0) {
        host = host.substr(7);
    } else if (host.rfind("https://", 0) == 0) {
        host = host.substr(8);
    } else if (host.rfind("ftp://", 0) == 0) {
        host = host.substr(6);
    }

    // Strip userinfo if present
    size_t at_pos = host.find('@');
    if (at_pos != std::string::npos) {
        host = host.substr(at_pos + 1);
    }

    // Strip path or query if passed in hostname
    size_t slash_pos = host.find('/');
    if (slash_pos != std::string::npos) {
        host = host.substr(0, slash_pos);
    }
    size_t query_pos = host.find('?');
    if (query_pos != std::string::npos) {
        host = host.substr(0, query_pos);
    }

    // Strip port
    size_t colon_pos = host.find(':');
    if (colon_pos != std::string::npos) {
        host = host.substr(0, colon_pos);
    }

    // Strip trailing dot
    while (!host.empty() && host.back() == '.') {
        host.pop_back();
    }

    // Strip www. or www[0-9]. prefix
    if (host.rfind("www.", 0) == 0) {
        host = host.substr(4);
    }

    return host;
}

bool URLParser::is_ip_address(const std::string& host) {
    if (host.empty()) return false;
    std::stringstream ss(host);
    std::string seg;
    int parts = 0;
    while (std::getline(ss, seg, '.')) {
        if (seg.empty() || seg.length() > 3) return false;
        for (char c : seg) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        }
        int val = std::stoi(seg);
        if (val < 0 || val > 255) return false;
        parts++;
    }
    return parts == 4;
}

bool URLParser::is_unusual_port(const std::string& port) {
    if (port.empty()) return false;
    // Standard web ports
    if (port == "80" || port == "443") return false;
    // Any other port (e.g. 8080, 8443, 2082, 3000, 9090) is non-standard
    return true;
}

bool URLParser::is_punycode_host(const std::string& host) {
    return host.find("xn--") != std::string::npos;
}

// RFC 3492 Punycode decode helper functions (Standard IETF implementation)
static uint32_t punycode_adapt(uint32_t delta, uint32_t numpoints, bool firsttime) {
    uint32_t k;
    delta = firsttime ? delta / 700 : delta / 2;
    delta += delta / numpoints;
    for (k = 0; delta > ((36 - 1) * 26) / 2; k += 36) {
        delta /= (36 - 1);
    }
    return k + (36 - 1 + 1) * delta / (delta + 38);
}

static uint32_t punycode_digit(char cp) {
    if (cp >= '0' && cp <= '9') return cp - '0' + 26;
    if (cp >= 'a' && cp <= 'z') return cp - 'a';
    if (cp >= 'A' && cp <= 'Z') return cp - 'A';
    return 36;
}

static bool punycode_decode_label(const std::string& input, std::vector<uint32_t>& output) {
    output.clear();
    size_t last_delim = input.rfind('-');
    size_t b = (last_delim == std::string::npos) ? 0 : last_delim;
    for (size_t j = 0; j < b; ++j) {
        output.push_back(static_cast<uint32_t>(input[j]));
    }
    size_t in = (b > 0) ? b + 1 : 0;
    uint32_t n = 128;
    uint32_t i = 0;
    uint32_t bias = 72;
    size_t in_len = input.length();

    while (in < in_len) {
        uint32_t oldi = i;
        uint32_t w = 1;
        for (uint32_t k = 36; ; k += 36) {
            if (in >= in_len) return false;
            uint32_t digit = punycode_digit(input[in++]);
            if (digit >= 36) return false;
            i += digit * w;
            uint32_t t = (k <= bias) ? 1 : ((k >= bias + 26) ? 26 : k - bias);
            if (digit < t) break;
            w *= (36 - t);
        }
        bias = punycode_adapt(i - oldi, static_cast<uint32_t>(output.size() + 1), oldi == 0);
        n += i / static_cast<uint32_t>(output.size() + 1);
        i %= static_cast<uint32_t>(output.size() + 1);
        output.insert(output.begin() + i, n);
        i++;
    }
    return true;
}

static void append_utf8_char(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

std::string URLParser::punycode_to_utf8(const std::string& punycode_host) {
    if (!is_punycode_host(punycode_host)) return punycode_host;

    std::stringstream ss(punycode_host);
    std::string label;
    std::string result;
    bool first = true;

    while (std::getline(ss, label, '.')) {
        if (!first) result += '.';
        first = false;

        if (label.rfind("xn--", 0) == 0 && label.length() > 4) {
            std::vector<uint32_t> codepoints;
            if (punycode_decode_label(label.substr(4), codepoints)) {
                for (uint32_t cp : codepoints) {
                    append_utf8_char(result, cp);
                }
            } else {
                result += label; // Malformed punycode fallback
            }
        } else {
            result += label;
        }
    }

    return result;
}

static char map_codepoint_to_ascii(uint32_t cp, bool& is_confusable) {
    switch (cp) {
        // Cyrillic to Latin visual confusables
        case 0x0430: case 0x0410: is_confusable = true; return 'a'; // а, А -> a
        case 0x0441: case 0x0421: is_confusable = true; return 'c'; // с, С -> c
        case 0x0435: case 0x0415: is_confusable = true; return 'e'; // е, Е -> e
        case 0x043E: case 0x041E: is_confusable = true; return 'o'; // о, О -> o
        case 0x0440: case 0x0420: is_confusable = true; return 'p'; // р, Р -> p
        case 0x0445: case 0x0425: is_confusable = true; return 'x'; // х, Х -> x
        case 0x0443: case 0x0423: is_confusable = true; return 'y'; // у, У -> y
        case 0x0456: case 0x0406: is_confusable = true; return 'i'; // і, І -> i
        case 0x0458: case 0x0408: is_confusable = true; return 'j'; // ј, Ј -> j
        case 0x0455: case 0x0405: is_confusable = true; return 's'; // ѕ, Ѕ -> s
        case 0x0501: case 0x0500: is_confusable = true; return 'd'; // ԁ, Ԃ -> d
        case 0x051B: case 0x051A: is_confusable = true; return 'q'; // ԛ, Ԛ -> q
        case 0x051D: case 0x051C: is_confusable = true; return 'w'; // ԝ, Ԝ -> w

        // Greek to Latin visual confusables
        case 0x03B1: case 0x0391: is_confusable = true; return 'a'; // α, Α -> a
        case 0x03BF: case 0x039F: is_confusable = true; return 'o'; // ο, Ο -> o
        case 0x03BD: is_confusable = true; return 'v';              // ν -> v
        case 0x03C1: case 0x03A1: is_confusable = true; return 'p'; // ρ, Ρ -> p
        case 0x03C4: is_confusable = true; return 't';              // τ -> t
        case 0x03BA: case 0x039A: is_confusable = true; return 'k'; // κ, Κ -> k
        case 0x03B9: case 0x0345: is_confusable = true; return 'i'; // ι -> i

        // Latin Accents & Diacritics
        case 0x00E0: case 0x00E1: case 0x00E2: case 0x00E3: case 0x00E4: case 0x00E5:
        case 0x00C0: case 0x00C1: case 0x00C2: case 0x00C3: case 0x00C4: case 0x00C5:
            is_confusable = true; return 'a';
        case 0x00E8: case 0x00E9: case 0x00EA: case 0x00EB:
        case 0x00C8: case 0x00C9: case 0x00CA: case 0x00CB:
            is_confusable = true; return 'e';
        case 0x00EC: case 0x00ED: case 0x00EE: case 0x00EF:
        case 0x00CC: case 0x00CD: case 0x00CE: case 0x00CF:
            is_confusable = true; return 'i';
        case 0x00F2: case 0x00F3: case 0x00F4: case 0x00F5: case 0x00F6: case 0x00F8:
        case 0x00D2: case 0x00D3: case 0x00D4: case 0x00D5: case 0x00D6: case 0x00D8:
            is_confusable = true; return 'o';
        case 0x00F9: case 0x00FA: case 0x00FB: case 0x00FC:
        case 0x00D9: case 0x00DA: case 0x00DB: case 0x00DC:
            is_confusable = true; return 'u';
        case 0x00E7: case 0x00C7:
            is_confusable = true; return 'c';
        case 0x00F1: case 0x00D1:
            is_confusable = true; return 'n';

        default:
            if (cp >= 0xFF01 && cp <= 0xFF5E) {
                // Fullwidth ASCII characters
                is_confusable = true;
                return static_cast<char>(cp - 0xFEE0);
            }
            if (cp < 128) {
                return static_cast<char>(std::tolower(static_cast<int>(cp)));
            }
            return '?';
    }
}

std::string URLParser::normalize_homoglyphs(const std::string& host, bool& is_puny, bool& has_confusables) {
    is_puny = is_punycode_host(host);
    has_confusables = false;

    std::stringstream ss(host);
    std::string label;
    std::string result;
    bool first = true;

    while (std::getline(ss, label, '.')) {
        if (!first) result += '.';
        first = false;

        if (label.rfind("xn--", 0) == 0 && label.length() > 4) {
            std::vector<uint32_t> codepoints;
            if (punycode_decode_label(label.substr(4), codepoints)) {
                for (uint32_t cp : codepoints) {
                    bool conf = false;
                    char asc = map_codepoint_to_ascii(cp, conf);
                    if (conf) has_confusables = true;
                    result += asc;
                }
            } else {
                result += label;
            }
        } else {
            // Check for raw UTF-8 non-ASCII characters
            for (size_t k = 0; k < label.length(); ++k) {
                unsigned char c = static_cast<unsigned char>(label[k]);
                if (c < 128) {
                    result += static_cast<char>(std::tolower(c));
                } else if ((c & 0xE0) == 0xC0 && k + 1 < label.length()) {
                    uint32_t cp = ((c & 0x1F) << 6) | (static_cast<unsigned char>(label[k + 1]) & 0x3F);
                    k += 1;
                    bool conf = false;
                    char asc = map_codepoint_to_ascii(cp, conf);
                    if (conf) has_confusables = true;
                    result += asc;
                } else if ((c & 0xF0) == 0xE0 && k + 2 < label.length()) {
                    uint32_t cp = ((c & 0x0F) << 12) | ((static_cast<unsigned char>(label[k + 1]) & 0x3F) << 6) |
                                  (static_cast<unsigned char>(label[k + 2]) & 0x3F);
                    k += 2;
                    bool conf = false;
                    char asc = map_codepoint_to_ascii(cp, conf);
                    if (conf) has_confusables = true;
                    result += asc;
                } else {
                    result += '?';
                }
            }
        }
    }

    return result;
}

std::string URLParser::extract_domain_label(const std::string& hostname) {
    std::string norm = normalize_hostname(hostname);
    if (norm.empty()) return "";

    // Split by '.'
    std::vector<std::string> parts;
    std::stringstream ss(norm);
    std::string segment;
    while (std::getline(ss, segment, '.')) {
        if (!segment.empty()) {
            parts.push_back(segment);
        }
    }

    if (parts.empty()) return "";
    if (parts.size() == 1) return parts[0];

    // Check for two-part ccTLDs like .co.uk, .com.br, .gov.uk, .com.au, .org.uk
    static const std::vector<std::string> two_part_tlds = {
        "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au",
        "com.br", "co.jp", "co.nz", "com.tw", "com.sg", "com.mx"
    };

    if (parts.size() >= 3) {
        std::string suffix = parts[parts.size() - 2] + "." + parts[parts.size() - 1];
        for (const auto& tld : two_part_tlds) {
            if (suffix == tld) {
                return parts[parts.size() - 3];
            }
        }
    }

    // Standard single TLD (e.g. example.com -> example)
    return parts[parts.size() - 2];
}

std::vector<std::string> URLParser::extract_tokens(const std::string& text) {
    std::vector<std::string> tokens;
    std::string current;
    for (char ch : text) {
        if (std::isalnum(static_cast<unsigned char>(ch))) {
            current.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
        } else {
            if (current.length() >= 2) {
                tokens.push_back(current);
            }
            current.clear();
        }
    }
    if (current.length() >= 2) {
        tokens.push_back(current);
    }
    return tokens;
}

ParsedURL URLParser::parse(const std::string& raw_url) {
    ParsedURL result;
    result.original_url = trim(raw_url);
    if (result.original_url.empty()) return result;

    std::string url = result.original_url;

    // 1. Extract Scheme
    size_t scheme_pos = url.find("://");
    if (scheme_pos != std::string::npos) {
        result.scheme = to_lower(url.substr(0, scheme_pos));
        url = url.substr(scheme_pos + 3);
    } else {
        result.scheme = "http"; // default
    }

    // 2. Extract Fragment
    size_t frag_pos = url.find('#');
    if (frag_pos != std::string::npos) {
        result.fragment = url.substr(frag_pos + 1);
        url = url.substr(0, frag_pos);
    }

    // 3. Extract Query
    size_t query_pos = url.find('?');
    if (query_pos != std::string::npos) {
        result.query = url.substr(query_pos + 1);
        url = url.substr(0, query_pos);
    }

    // 4. Extract Path
    size_t slash_pos = url.find('/');
    if (slash_pos != std::string::npos) {
        result.path = url.substr(slash_pos);
        url = url.substr(0, slash_pos);
    } else {
        result.path = "/";
    }

    // Safely percent-decode path and query components after structural separation
    result.decoded_path = percent_decode(result.path, true);
    result.decoded_query = percent_decode(result.query, true);
    result.has_obfuscated_path = (result.decoded_path != result.path);

    // 5. Authority separation (userinfo@host:port)
    size_t at_pos = url.find('@');
    if (at_pos != std::string::npos) {
        result.userinfo = url.substr(0, at_pos);
        url = url.substr(at_pos + 1);
    }

    size_t colon_pos = url.find(':');
    if (colon_pos != std::string::npos) {
        result.host = url.substr(0, colon_pos);
        result.port = url.substr(colon_pos + 1);
    } else {
        result.host = url;
    }

    result.host = normalize_hostname(result.host);
    result.domain_label = extract_domain_label(result.host);

    // IP address and Unusual port analysis
    result.is_ip_host = is_ip_address(result.host);
    result.is_unusual_port = is_unusual_port(result.port);

    // IDN Punycode & Confusable Normalization
    result.unicode_host = punycode_to_utf8(result.host);
    result.homoglyph_ascii_host = normalize_homoglyphs(result.host, result.is_punycode, result.has_confusables);

    // Build registered domain
    std::stringstream hss(result.host);
    std::vector<std::string> hparts;
    std::string hseg;
    while (std::getline(hss, hseg, '.')) {
        if (!hseg.empty()) hparts.push_back(hseg);
    }

    if (hparts.size() >= 2) {
        result.registered_domain = hparts[hparts.size() - 2] + "." + hparts[hparts.size() - 1];
        for (size_t i = 0; i < hparts.size() - 2; ++i) {
            result.subdomains.push_back(hparts[i]);
        }
    } else {
        result.registered_domain = result.host;
    }

    // Path segments
    std::stringstream pss(result.path);
    std::string psegi;
    while (std::getline(pss, psegi, '/')) {
        if (!psegi.empty()) result.path_segments.push_back(psegi);
    }

    // Tokens extraction (from raw URL, decoded path/query, and homoglyph skeleton)
    result.tokens = extract_tokens(result.original_url);
    if (result.decoded_path != result.path || result.decoded_query != result.query) {
        auto dec_tokens = extract_tokens(result.decoded_path + " " + result.decoded_query);
        for (const auto& tok : dec_tokens) {
            bool found = false;
            for (const auto& existing : result.tokens) {
                if (existing == tok) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                result.tokens.push_back(tok);
            }
        }
    }

    // Add tokens from homoglyph ASCII skeleton if visual confusables were mapped
    if (result.has_confusables && !result.homoglyph_ascii_host.empty()) {
        auto homoglyph_tokens = extract_tokens(result.homoglyph_ascii_host);
        for (const auto& tok : homoglyph_tokens) {
            bool found = false;
            for (const auto& existing : result.tokens) {
                if (existing == tok) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                result.tokens.push_back(tok);
            }
        }
    }

    return result;
}

} // namespace phishtrace
