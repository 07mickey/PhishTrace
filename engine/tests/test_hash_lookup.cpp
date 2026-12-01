/**
 * @file test_hash_lookup.cpp
 * @brief Unit tests for Hash-Table based Known Malicious Threat Lookup.
 */

#include <iostream>
#include <cassert>
#include "../src/hash_lookup.h"

using namespace phishtrace;

void test_basic_hash_insertion_and_lookup() {
    std::cout << "[RUNNING] test_basic_hash_insertion_and_lookup...\n";
    HashLookup table;
    assert(table.size() == 0);

    assert(table.insert("known-malicious.example", "phishing", "PhishTank") == true);
    assert(table.insert("paypal-security-update.com", "credential_harvesting", "OpenPhish") == true);
    assert(table.insert("http://evil-site.com/login", "malware", "URLhaus") == true);

    assert(table.size() == 3);

    // Exact domain lookup
    auto res1 = table.lookup_raw("http://known-malicious.example");
    assert(res1.matched == true);
    assert(res1.threat_type == "phishing");
    assert(res1.source == "PhishTank");

    // Exact URL lookup
    auto res2 = table.lookup_raw("http://evil-site.com/login");
    assert(res2.matched == true);
    assert(res2.threat_type == "malware");

    // Negative lookup (clean site)
    auto res3 = table.lookup_raw("https://google.com/search");
    assert(res3.matched == false);
    assert(res3.matched_indicator.empty());

    std::cout << "[PASSED] test_basic_hash_insertion_and_lookup\n";
}

void test_normalization_rules() {
    std::cout << "[RUNNING] test_normalization_rules...\n";
    HashLookup table;
    table.insert("bad-domain.com", "phishing", "test");

    // Should match regardless of protocol, www, port, or trailing slash
    assert(table.lookup_raw("https://bad-domain.com").matched == true);
    assert(table.lookup_raw("http://www.bad-domain.com/").matched == true);
    assert(table.lookup_raw("http://bad-domain.com:8080/").matched == true);
    assert(table.lookup_raw("BAD-DOMAIN.COM").matched == true);
    assert(table.lookup_raw("  https://WWW.BAD-DOMAIN.COM:443/  ").matched == true);

    std::cout << "[PASSED] test_normalization_rules\n";
}

void test_hierarchical_domain_lookup() {
    std::cout << "[RUNNING] test_hierarchical_domain_lookup...\n";
    HashLookup table;
    // Insert parent malicious domain
    table.insert("attacker-c2.net", "botnet", "Feodo");

    // A subdomain query should trigger parent domain match
    auto res = table.lookup_raw("http://login.chase.attacker-c2.net/verify");
    assert(res.matched == true);
    assert(res.match_level == "parent_domain");
    assert(res.matched_indicator == "attacker-c2.net");

    std::cout << "[PASSED] test_hierarchical_domain_lookup\n";
}

void test_duplicate_and_empty_records() {
    std::cout << "[RUNNING] test_duplicate_and_empty_records...\n";
    HashLookup table;

    // Empty insertion
    assert(table.insert("") == false);
    assert(table.insert("   ") == false);
    assert(table.size() == 0);

    // Duplicate insertion
    assert(table.insert("evil.com", "phishing", "feed1") == true);
    assert(table.insert("evil.com", "phishing", "feed2") == false);
    assert(table.insert("EVIL.COM", "phishing", "feed3") == false);
    assert(table.insert("http://www.evil.com/", "phishing", "feed4") == false);
    assert(table.size() == 1);

    std::cout << "[PASSED] test_duplicate_and_empty_records\n";
}

void test_missing_data_file() {
    std::cout << "[RUNNING] test_missing_data_file...\n";
    HashLookup table;
    size_t loaded = table.load_from_file("non_existent_file_path_12345.txt");
    assert(loaded == 0);
    std::cout << "[PASSED] test_missing_data_file\n";
}

void test_hash_lookup_negative_and_crash_regression() {
    std::cout << "[RUNNING] test_hash_lookup_negative_and_crash_regression...\n";
    HashLookup table;
    table.insert("bad-domain.test", "phishing", "test_source", "domain_exact", "known_phishing");
    table.insert("https://evil.test/path/login", "phishing", "test_source", "url_exact", "known_phishing");

    // 1. Negative lookup via raw string: clean / unknown URLs
    auto res_raw1 = table.lookup_raw("https://documentation-docs.test/library/manual/index.html");
    assert(res_raw1.matched == false);
    assert(res_raw1.target_type.empty());
    assert(res_raw1.dataset_category.empty());
    assert(res_raw1.matched_key.empty());

    auto res_raw2 = table.lookup_raw("https://unknown-domain.test/portal/home");
    assert(res_raw2.matched == false);

    // 2. Previously crashing test case: ParsedURL negative lookup (missing return bug)
    // In prior versions, HashLookup::lookup(const ParsedURL&) fell off end without returning a value
    ParsedURL parsed_benign = URLParser::parse("https://documentation-docs.test/library/manual/index.html");
    auto res_parsed1 = table.lookup(parsed_benign);
    assert(res_parsed1.matched == false);
    assert(res_parsed1.target_type.empty());
    assert(res_parsed1.dataset_category.empty());
    assert(res_parsed1.matched_key.empty());

    ParsedURL parsed_unknown = URLParser::parse("https://unknown-domain.test/portal/home");
    auto res_parsed2 = table.lookup(parsed_unknown);
    assert(res_parsed2.matched == false);

    ParsedURL parsed_empty = URLParser::parse("");
    auto res_empty = table.lookup(parsed_empty);
    assert(res_empty.matched == false);

    // 3. Positive verification of target_type and dataset_category
    ParsedURL parsed_url_hit = URLParser::parse("https://evil.test/path/login");
    auto res_url_hit = table.lookup(parsed_url_hit);
    assert(res_url_hit.matched == true);
    assert(res_url_hit.target_type == "url_exact");
    assert(res_url_hit.dataset_category == "known_phishing");

    ParsedURL parsed_domain_hit = URLParser::parse("https://bad-domain.test/some/other/path");
    auto res_domain_hit = table.lookup(parsed_domain_hit);
    assert(res_domain_hit.matched == true);
    assert(res_domain_hit.target_type == "domain_exact");
    assert(res_domain_hit.dataset_category == "known_phishing");

    std::cout << "[PASSED] test_hash_lookup_negative_and_crash_regression\n";
}

void test_synthetic_hash_indicators_contract() {
    std::cout << "[RUNNING] test_synthetic_hash_indicators_contract...\n";
    HashLookup table;

    // Load actual or synthetic test records corresponding to M3 fixtures
    table.insert("https://bad-indicator.test/auth/login.html", "phishing", "synthetic", "url_exact", "known_phishing");
    table.insert("phishing-domain.test", "phishing", "synthetic", "domain_exact", "known_phishing");
    table.insert("auth.internal-service.test", "benign", "synthetic", "domain_exact", "known_benign");

    // Exact phishing URL match
    ParsedURL case1 = URLParser::parse("https://bad-indicator.test/auth/login.html");
    auto res1 = table.lookup(case1);
    assert(res1.matched == true);
    assert(res1.target_type == "url_exact");
    assert(res1.dataset_category == "known_phishing");

    // Exact phishing domain match
    ParsedURL case2 = URLParser::parse("https://phishing-domain.test/landing");
    auto res2 = table.lookup(case2);
    assert(res2.matched == true);
    assert(res2.target_type == "domain_exact");
    assert(res2.dataset_category == "known_phishing");

    // Exact benign domain match (algorithmic indicator only; never proof of safety)
    ParsedURL case3 = URLParser::parse("https://auth.internal-service.test/status");
    auto res3 = table.lookup(case3);
    assert(res3.matched == true);
    assert(res3.target_type == "domain_exact");
    assert(res3.dataset_category == "known_benign");

    // Negative match
    ParsedURL case4 = URLParser::parse("https://unknown-domain.test/portal/home");
    auto res4 = table.lookup(case4);
    assert(res4.matched == false);
    assert(res4.target_type.empty());
    assert(res4.dataset_category.empty());

    std::cout << "[PASSED] test_synthetic_hash_indicators_contract\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << " Running Hash Lookup Unit Tests\n";
    std::cout << "========================================\n";

    test_basic_hash_insertion_and_lookup();
    test_normalization_rules();
    test_hierarchical_domain_lookup();
    test_duplicate_and_empty_records();
    test_missing_data_file();
    test_hash_lookup_negative_and_crash_regression();
    test_synthetic_hash_indicators_contract();

    std::cout << "========================================\n";
    std::cout << " ALL HASH LOOKUP TESTS PASSED! \n";
    std::cout << "========================================\n";
    return 0;
}

