/**
 * @file test_trie.cpp
 * @brief Unit tests for Trie-based suspicious pattern detection.
 */

#include <iostream>
#include <cassert>
#include <vector>
#include "../src/trie.h"

using namespace phishtrace;

void test_basic_insertion_and_search() {
    std::cout << "[RUNNING] test_basic_insertion_and_search...\n";
    Trie trie;
    assert(trie.size() == 0);

    assert(trie.insert("login", "credential", 1.0) == true);
    assert(trie.insert("verify", "security", 0.9) == true);
    assert(trie.insert("account", "account", 0.8) == true);
    assert(trie.insert("secure", "security", 0.7) == true);

    assert(trie.size() == 4);

    // Exact search positive tests
    assert(trie.search_exact("login") == true);
    assert(trie.search_exact("verify") == true);
    assert(trie.search_exact("account") == true);
    assert(trie.search_exact("secure") == true);

    // Exact search case insensitivity
    assert(trie.search_exact("LOGIN") == true);
    assert(trie.search_exact("VeRiFy") == true);

    // Exact search negative tests
    assert(trie.search_exact("log") == false);
    assert(trie.search_exact("verification") == false);
    assert(trie.search_exact("apple") == false);
    assert(trie.search_exact("") == false);

    std::cout << "[PASSED] test_basic_insertion_and_search\n";
}

void test_repeated_and_empty_patterns() {
    std::cout << "[RUNNING] test_repeated_and_empty_patterns...\n";
    Trie trie;

    // Empty pattern insertion should fail gracefully
    assert(trie.insert("") == false);
    assert(trie.insert("   ") == false);
    assert(trie.size() == 0);

    // Repeated pattern insertion should return false (already present)
    assert(trie.insert("update", "urgency", 0.8) == true);
    assert(trie.insert("update", "urgency", 0.9) == false);
    assert(trie.insert("UPDATE", "urgency", 0.9) == false);
    assert(trie.size() == 1);

    std::cout << "[PASSED] test_repeated_and_empty_patterns\n";
}

void test_overlapping_and_prefix_patterns() {
    std::cout << "[RUNNING] test_overlapping_and_prefix_patterns...\n";
    Trie trie;

    // Overlapping patterns: "log", "login", "login-verify"
    assert(trie.insert("log", "general", 0.5) == true);
    assert(trie.insert("login", "credential", 1.0) == true);
    assert(trie.insert("login-verify", "composite", 0.9) == true);

    assert(trie.search_exact("log") == true);
    assert(trie.search_exact("login") == true);
    assert(trie.search_exact("login-verify") == true);
    assert(trie.search_exact("login-") == false);

    assert(trie.starts_with("log") == true);
    assert(trie.starts_with("logi") == true);
    assert(trie.starts_with("login-ver") == true);
    assert(trie.starts_with("xyz") == false);

    std::cout << "[PASSED] test_overlapping_and_prefix_patterns\n";
}

void test_substring_search_and_component_tracking() {
    std::cout << "[RUNNING] test_substring_search_and_component_tracking...\n";
    Trie trie;
    trie.insert("login", "credential", 1.0);
    trie.insert("verify", "security", 0.9);
    trie.insert("account", "account", 0.8);
    trie.insert("security", "security", 0.8);

    // URL path matching
    std::string test_path = "/myaccount/verify/session";
    auto matches = trie.search_substrings(test_path, "path");

    bool found_account = false;
    bool found_verify = false;
    for (const auto& m : matches) {
        if (m.pattern == "account") {
            found_account = true;
            assert(m.component == "path");
        }
        if (m.pattern == "verify") {
            found_verify = true;
            assert(m.component == "path");
        }
    }
    assert(found_account);
    assert(found_verify);

    // Scan full URL struct
    ParsedURL parsed = URLParser::parse("https://login.example.com/security/account?action=verify");
    auto full_matches = trie.scan_url(parsed);

    bool host_has_login = false;
    bool path_has_security = false;
    bool path_has_account = false;
    bool query_has_verify = false;

    for (const auto& m : full_matches) {
        if (m.pattern == "login" && m.component == "hostname") host_has_login = true;
        if (m.pattern == "security" && m.component == "path") path_has_security = true;
        if (m.pattern == "account" && m.component == "path") path_has_account = true;
        if (m.pattern == "verify" && m.component == "query") query_has_verify = true;
    }

    assert(host_has_login);
    assert(path_has_security);
    assert(path_has_account);
    assert(query_has_verify);

    std::cout << "[PASSED] test_substring_search_and_component_tracking\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << " Running Trie Unit Tests\n";
    std::cout << "========================================\n";

    test_basic_insertion_and_search();
    test_repeated_and_empty_patterns();
    test_overlapping_and_prefix_patterns();
    test_substring_search_and_component_tracking();

    std::cout << "========================================\n";
    std::cout << " ALL TRIE TESTS PASSED SUCCESSFULLY! \n";
    std::cout << "========================================\n";
    return 0;
}
