/**
 * @file test_integration.cpp
 * @brief Integration tests for PhishTrace Combined Detection Engine.
 */

#include <iostream>
#include <cassert>
#include "../src/url_parser.h"
#include "../src/trie.h"
#include "../src/hash_lookup.h"
#include "../src/edit_distance.h"
#include "../src/json_helper.h"

using namespace phishtrace;

void test_full_pipeline_typosquatting() {
    std::cout << "[RUNNING] test_full_pipeline_typosquatting...\n";

    Trie trie;
    trie.insert("login", "credential", 1.0);
    trie.insert("verify", "security", 0.9);

    HashLookup hash_table;
    hash_table.insert("known-malicious.example", "phishing", "test_feed");

    EditDistanceEngine edit_engine;
    edit_engine.add_reference_brand("paypal", "paypal.com");

    ParsedURL parsed = URLParser::parse("https://paypa1.com/login/verify");

    auto trie_matches = trie.scan_url(parsed);
    auto hash_result = hash_table.lookup(parsed);
    auto edit_matches = edit_engine.detect_lookalikes(parsed, 2);

    assert(trie_matches.size() >= 2);
    assert(hash_result.matched == false);
    assert(!edit_matches.empty());
    assert(edit_matches[0].target_brand == "paypal");
    assert(edit_matches[0].edit_distance == 1);

    std::string json = JSONHelper::serialize_result(
        parsed.original_url, parsed.host, 4,
        trie_matches, hash_result, edit_matches, 0.42
    );

    assert(json.find("\"schema_version\": \"1.0\"") != std::string::npos);
    assert(json.find("\"status\": \"ok\"") != std::string::npos);
    assert(json.find("\"login\"") != std::string::npos);
    assert(json.find("\"paypal\"") != std::string::npos);
    assert(json.find("\"is_typosquat_candidate\": true") != std::string::npos);

    std::cout << "[PASSED] test_full_pipeline_typosquatting\n";
}

void test_full_pipeline_blacklist_hit() {
    std::cout << "[RUNNING] test_full_pipeline_blacklist_hit...\n";

    Trie trie;
    HashLookup hash_table;
    hash_table.insert("paypal-security-update.com", "credential_harvesting", "OpenPhish", "domain_exact", "known_phishing");
    EditDistanceEngine edit_engine;

    ParsedURL parsed = URLParser::parse("https://paypal-security-update.com/account/login");

    auto trie_matches = trie.scan_url(parsed);
    auto hash_result = hash_table.lookup(parsed);
    auto edit_matches = edit_engine.detect_lookalikes(parsed, 2);

    assert(hash_result.matched == true);

    std::string json = JSONHelper::serialize_result(
        parsed.original_url, parsed.host, 4,
        trie_matches, hash_result, edit_matches, 0.25
    );
    assert(json.find("\"schema_version\": \"1.0\"") != std::string::npos);
    assert(json.find("\"status\": \"ok\"") != std::string::npos);
    assert(json.find("\"matched\": true") != std::string::npos);
    assert(json.find("\"target_type\": \"domain_exact\"") != std::string::npos);
    assert(json.find("\"dataset_category\": \"known_phishing\"") != std::string::npos);

    std::cout << "[PASSED] test_full_pipeline_blacklist_hit\n";
}

void test_error_handling_malformed_and_empty() {
    std::cout << "[RUNNING] test_error_handling_malformed_and_empty...\n";

    std::string err1 = JSONHelper::serialize_error("Empty URL input provided", 0.05);
    assert(err1.find("\"status\": \"error\"") != std::string::npos);
    assert(err1.find("\"schema_version\": \"1.0\"") != std::string::npos);
    assert(err1.find("Empty URL input provided") != std::string::npos);

    ParsedURL parsed = URLParser::parse("");
    assert(parsed.host.empty());

    // JSON parsing with escaped characters
    std::string json_input = "{\"schema_version\":\"1.0\",\"request_id\":\"req-test-123\",\"url\":\"https:\\/\\/evil.test\\/login\",\"timeout_ms\":2000}";
    auto req = JSONHelper::parse_request(json_input);
    assert(req.has_request_id == true);
    assert(req.request_id == "req-test-123");
    assert(req.url == "https://evil.test/login");
    assert(req.timeout_ms == 2000);

    std::cout << "[PASSED] test_error_handling_malformed_and_empty\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << " Running Integration Tests\n";
    std::cout << "========================================\n";

    test_full_pipeline_typosquatting();
    test_full_pipeline_blacklist_hit();
    test_error_handling_malformed_and_empty();

    std::cout << "========================================\n";
    std::cout << " ALL INTEGRATION TESTS PASSED! \n";
    std::cout << "========================================\n";
    return 0;
}

