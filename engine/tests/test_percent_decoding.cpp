/**
 * @file test_percent_decoding.cpp
 * @brief Unit tests for safe URL percent-decoding and keyword extraction.
 */

#include <iostream>
#include <cassert>
#include <string>
#include "../src/url_parser.h"
#include "../src/trie.h"
#include "../src/hash_lookup.h"
#include "../src/edit_distance.h"

using namespace phishtrace;

void test_full_hex_decoding() {
    std::cout << "[RUNNING] test_full_hex_decoding (%6c%6f%67%69%6e -> login)...\n";
    std::string encoded = "%6c%6f%67%69%6e";
    std::string decoded = URLParser::percent_decode(encoded, true);
    assert(decoded == "login");

    std::string verify_enc = "%76%65%72%69%66%79";
    assert(URLParser::percent_decode(verify_enc, true) == "verify");

    std::cout << "[PASSED] test_full_hex_decoding\n";
}

void test_mixed_encoded_unencoded() {
    std::cout << "[RUNNING] test_mixed_encoded_unencoded...\n";
    assert(URLParser::percent_decode("log%69n", true) == "login");
    assert(URLParser::percent_decode("%76erify", true) == "verify");
    assert(URLParser::percent_decode("acc%6funt", true) == "account");
    assert(URLParser::percent_decode("sec%75re", true) == "secure");
    std::cout << "[PASSED] test_mixed_encoded_unencoded\n";
}

void test_case_insensitivity_hex_digits() {
    std::cout << "[RUNNING] test_case_insensitivity_hex_digits...\n";
    // Lowercase hex
    assert(URLParser::percent_decode("%6c%6f%67%69%6e", true) == "login");
    // Uppercase hex
    assert(URLParser::percent_decode("%6C%6F%67%69%6E", true) == "login");
    // Mixed case hex
    assert(URLParser::percent_decode("%6c%6F%67%69%6E", true) == "login");
    assert(URLParser::percent_decode("%7A", true) == "z");
    assert(URLParser::percent_decode("%7a", true) == "z");
    std::cout << "[PASSED] test_case_insensitivity_hex_digits\n";
}

void test_malformed_percent_sequences() {
    std::cout << "[RUNNING] test_malformed_percent_sequences...\n";
    // Trailing percent at end of string
    assert(URLParser::percent_decode("test%", true) == "test%");
    // Incomplete hex sequence (single hex digit)
    assert(URLParser::percent_decode("test%6", true) == "test%6");
    // Non-hex digits
    assert(URLParser::percent_decode("test%ZZ", true) == "test%ZZ");
    assert(URLParser::percent_decode("test%2G", true) == "test%2G");
    assert(URLParser::percent_decode("discount 100% off", true) == "discount 100% off");
    // Multiple lone percents
    assert(URLParser::percent_decode("%%%6c", true) == "%%l");
    // Double decoding protection: %256c should decode ONLY to %6c, NOT to l
    assert(URLParser::percent_decode("%256c", true) == "%6c");
    std::cout << "[PASSED] test_malformed_percent_sequences\n";
}

void test_encoded_reserved_characters() {
    std::cout << "[RUNNING] test_encoded_reserved_characters (%2F, etc.)...\n";
    // With decode_reserved = false (preserves structural separators)
    assert(URLParser::percent_decode("%2Flogin%2Fverify", false) == "%2Flogin%2Fverify");
    assert(URLParser::percent_decode("%3Fquery%3Dtest", false) == "%3Fquery%3Dtest");
    assert(URLParser::percent_decode("attacker%2Ecom", false) == "attacker%2Ecom");

    // With decode_reserved = true (used in component buffers)
    assert(URLParser::percent_decode("%2Flogin%2Fverify", true) == "/login/verify");
    assert(URLParser::percent_decode("%3Fquery%3Dtest", true) == "?query=test");
    assert(URLParser::percent_decode("attacker%2Ecom", true) == "attacker.com");

    // URL parsing structural integrity test
    ParsedURL parsed = URLParser::parse("https://example.com/item%2Fview?redirect=%2Flogin");
    assert(parsed.path == "/item%2Fview");
    assert(parsed.decoded_path == "/item/view");
    assert(parsed.query == "redirect=%2Flogin");
    assert(parsed.decoded_query == "redirect=/login");
    std::cout << "[PASSED] test_encoded_reserved_characters\n";
}

void test_trie_detection_on_encoded_and_legitimate() {
    std::cout << "[RUNNING] test_trie_detection_on_encoded_and_legitimate...\n";
    Trie trie;
    trie.insert("login", "credential", 1.0);
    trie.insert("verify", "security", 0.9);
    trie.insert("account", "account", 0.8);
    trie.insert("signin", "credential", 1.0);

    // 1. Phishing URL with hex-encoded login: https://attacker.com/%6c%6f%67%69%6e
    ParsedURL phish_url = URLParser::parse("https://attacker-domain.com/%6c%6f%67%69%6e");
    auto matches = trie.scan_url(phish_url);
    bool found_login = false;
    for (const auto& m : matches) {
        if (m.pattern == "login") found_login = true;
    }
    assert(found_login);

    // 2. Legitimate URL containing keywords: https://github.com/login
    ParsedURL legit_github = URLParser::parse("https://github.com/login");
    auto legit_matches = trie.scan_url(legit_github);
    assert(!legit_matches.empty());
    assert(legit_matches[0].pattern == "login");

    // 3. Legitimate URL with subdomains: https://accounts.google.com/signin
    ParsedURL legit_google = URLParser::parse("https://accounts.google.com/signin");
    auto google_matches = trie.scan_url(legit_google);
    bool found_signin = false;
    bool found_account = false;
    for (const auto& m : google_matches) {
        if (m.pattern == "signin") found_signin = true;
        if (m.pattern == "account") found_account = true;
    }
    assert(found_signin);
    assert(found_account);

    // Ensure legitimate brand immunity in EditDistance
    EditDistanceEngine edit_engine;
    edit_engine.add_reference_brand("google", "google.com");
    edit_engine.add_reference_brand("github", "github.com");
    auto lookalikes_google = edit_engine.detect_lookalikes(legit_google);
    assert(lookalikes_google.empty() || !lookalikes_google[0].is_typosquat_candidate);
    auto lookalikes_github = edit_engine.detect_lookalikes(legit_github);
    assert(lookalikes_github.empty() || !lookalikes_github[0].is_typosquat_candidate);

    std::cout << "[PASSED] test_trie_detection_on_encoded_and_legitimate\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << " Running Percent-Decoding Unit Tests\n";
    std::cout << "========================================\n";

    test_full_hex_decoding();
    test_mixed_encoded_unencoded();
    test_case_insensitivity_hex_digits();
    test_malformed_percent_sequences();
    test_encoded_reserved_characters();
    test_trie_detection_on_encoded_and_legitimate();

    std::cout << "========================================\n";
    std::cout << " ALL PERCENT-DECODING TESTS PASSED! \n";
    std::cout << "========================================\n";
    return 0;
}
