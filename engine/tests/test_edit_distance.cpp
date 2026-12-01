/**
 * @file test_edit_distance.cpp
 * @brief Unit tests for Levenshtein Edit Distance and Brand Lookalike Detection.
 */

#include <iostream>
#include <cassert>
#include "../src/edit_distance.h"

using namespace phishtrace;

void test_pairwise_levenshtein_distance() {
    std::cout << "[RUNNING] test_pairwise_levenshtein_distance...\n";

    // 1. Identical strings
    assert(EditDistanceEngine::compute_distance("paypal", "paypal") == 0);
    assert(EditDistanceEngine::compute_distance("", "") == 0);

    // 2. Single substitution (typosquatting)
    assert(EditDistanceEngine::compute_distance("paypal", "paypa1") == 1);
    assert(EditDistanceEngine::compute_distance("google", "goog1e") == 1);
    assert(EditDistanceEngine::compute_distance("amazon", "amaz0n") == 1);

    // 3. Insertion
    assert(EditDistanceEngine::compute_distance("paypal", "paypals") == 1);
    assert(EditDistanceEngine::compute_distance("apple", "applee") == 1);

    // 4. Deletion
    assert(EditDistanceEngine::compute_distance("paypal", "paypl") == 1);
    assert(EditDistanceEngine::compute_distance("netflix", "netflx") == 1);

    // 5. Empty strings vs non-empty
    assert(EditDistanceEngine::compute_distance("", "test") == 4);
    assert(EditDistanceEngine::compute_distance("hello", "") == 5);

    // 6. Completely dissimilar strings (no common chars)
    assert(EditDistanceEngine::compute_distance("abc", "xyz") == 3);

    // 7. Distance symmetry: dist(a, b) == dist(b, a)
    assert(EditDistanceEngine::compute_distance("kitten", "sitting") ==
           EditDistanceEngine::compute_distance("sitting", "kitten"));
    assert(EditDistanceEngine::compute_distance("kitten", "sitting") == 3);

    std::cout << "[PASSED] test_pairwise_levenshtein_distance\n";
}

void test_similarity_ratio() {
    std::cout << "[RUNNING] test_similarity_ratio...\n";

    double sim_exact = EditDistanceEngine::compute_similarity("paypal", "paypal");
    assert(sim_exact == 1.0);

    // "paypal" (6) vs "paypa1" (6): dist 1 -> ratio 1 - 1/6 = 0.8333...
    double sim_typo = EditDistanceEngine::compute_similarity("paypal", "paypa1");
    assert(sim_typo > 0.83 && sim_typo < 0.84);

    double sim_empty = EditDistanceEngine::compute_similarity("", "");
    assert(sim_empty == 1.0);

    std::cout << "[PASSED] test_similarity_ratio\n";
}

void test_brand_lookalike_detection() {
    std::cout << "[RUNNING] test_brand_lookalike_detection...\n";
    EditDistanceEngine engine;
    engine.add_reference_brand("paypal", "paypal.com");
    engine.add_reference_brand("google", "google.com");
    engine.add_reference_brand("microsoft", "microsoft.com");
    engine.add_reference_brand("apple", "apple.com");

    // Positive case: typosquat domain (paypa1.com)
    auto matches1 = engine.detect_lookalikes_raw("https://paypa1.com/login");
    assert(!matches1.empty());
    assert(matches1[0].target_brand == "paypal");
    assert(matches1[0].tested_token == "paypa1");
    assert(matches1[0].edit_distance == 1);

    // Positive case: typosquat with subdomains and hyphens (goog1e-auth.net)
    auto matches2 = engine.detect_lookalikes_raw("https://goog1e-auth.net/portal");
    assert(!matches2.empty());
    bool found_google = false;
    for (const auto& m : matches2) {
        if (m.target_brand == "google" && m.edit_distance == 1) {
            found_google = true;
        }
    }
    assert(found_google);

    // Positive case: subdomain spoofing on attacker domain (paypal.attacker.com)
    auto matches3 = engine.detect_lookalikes_raw("https://paypal.attacker-domain.org/webscr");
    assert(!matches3.empty());
    bool found_subdomain_spoof = false;
    for (const auto& m : matches3) {
        if (m.target_brand == "paypal" && m.match_type == "subdomain_spoofing") {
            found_subdomain_spoof = true;
        }
    }
    assert(found_subdomain_spoof);

    // Negative case: The REAL PayPal domain (paypal.com) MUST NOT be flagged as lookalike
    auto matches_benign = engine.detect_lookalikes_raw("https://www.paypal.com/signin");
    assert(matches_benign.empty() || !matches_benign[0].is_typosquat_candidate);

    // Negative case: Authentic google subdomain (accounts.google.com)
    auto matches_benign_google = engine.detect_lookalikes_raw("https://accounts.google.com/login");
    assert(matches_benign_google.empty() || !matches_benign_google[0].is_typosquat_candidate);

    // Negative case: Unrelated clean domain (example.com)
    auto matches_unrelated = engine.detect_lookalikes_raw("https://example.com/blog");
    assert(matches_unrelated.empty() || !matches_unrelated[0].is_typosquat_candidate);

    // Negative case: Short unrelated token "bad" vs 4-char brand "ebay" (dist=2, sim=0.50 < 0.60)
    engine.add_reference_brand("ebay", "ebay.com");
    auto matches_bad = engine.detect_lookalikes_raw("https://bad-indicator.test/auth/login.html");
    assert(matches_bad.empty() || !matches_bad[0].is_typosquat_candidate);

    std::cout << "[PASSED] test_brand_lookalike_detection\n";
}

void test_osa_transposition_and_synthetic_fixtures() {
    std::cout << "[RUNNING] test_osa_transposition_and_synthetic_fixtures...\n";

    // 1. Identical strings return distance 0
    assert(EditDistanceEngine::compute_distance("starlightpay", "starlightpay") == 0);
    assert(EditDistanceEngine::compute_distance("apexbank", "apexbank") == 0);
    assert(EditDistanceEngine::compute_distance("", "") == 0);

    // 2. Single substitution returns distance 1
    assert(EditDistanceEngine::compute_distance("nexuscl0ud", "nexuscloud") == 1);
    assert(EditDistanceEngine::compute_distance("g00gle", "google") == 2);

    // 3. Single insertion or deletion returns distance 1
    assert(EditDistanceEngine::compute_distance("apexbnk", "apexbank") == 1);
    assert(EditDistanceEngine::compute_distance("apexbankk", "apexbank") == 1);

    // 4. Single adjacent transposition returns distance 1 (crucial OSA requirement)
    assert(EditDistanceEngine::compute_distance("ab", "ba") == 1);
    assert(EditDistanceEngine::compute_distance("ba", "ab") == 1);
    assert(EditDistanceEngine::compute_distance("starligthpay", "starlightpay") == 1);
    assert(EditDistanceEngine::compute_distance("starlightpay", "starligthpay") == 1);

    // 5. Two edits (deletion + insertion): vortxmaill vs vortexmail == 2
    assert(EditDistanceEngine::compute_distance("vortxmaill", "vortexmail") == 2);

    // 6. Empty strings and unequal lengths behave correctly
    assert(EditDistanceEngine::compute_distance("", "apexbank") == 8);
    assert(EditDistanceEngine::compute_distance("apexbank", "") == 8);
    assert(EditDistanceEngine::compute_distance("a", "abcde") == 4);

    // 7. Test synthetic brand fixtures with EditDistanceEngine
    EditDistanceEngine engine;
    engine.add_reference_brand("apexbank", "apexbank.test");
    engine.add_reference_brand("nexuscloud", "nexuscloud.test");
    engine.add_reference_brand("starlightpay", "starlightpay.test");
    engine.add_reference_brand("vortexmail", "vortexmail.test");

    // Case-005: single deletion (apexbnk.test -> apexbank, dist 1)
    auto m5 = engine.detect_lookalikes_raw("https://apexbnk.test/account/login");
    assert(!m5.empty());
    assert(m5[0].target_brand == "apexbank");
    assert(m5[0].edit_distance == 1);
    assert(m5[0].is_typosquat_candidate == true);

    // Case-006: single substitution (nexuscl0ud.test -> nexuscloud, dist 1)
    auto m6 = engine.detect_lookalikes_raw("https://nexuscl0ud.test/support/verify");
    assert(!m6.empty());
    assert(m6[0].target_brand == "nexuscloud");
    assert(m6[0].edit_distance == 1);
    assert(m6[0].is_typosquat_candidate == true);

    // Case-007: transposition (starligthpay.test -> starlightpay, dist 1)
    auto m7 = engine.detect_lookalikes_raw("https://starligthpay.test/wallet/confirm");
    assert(!m7.empty());
    assert(m7[0].target_brand == "starlightpay");
    assert(m7[0].edit_distance == 1);
    assert(m7[0].is_typosquat_candidate == true);

    // Case-008: distance 2 (vortxmaill.test -> vortexmail, dist 2)
    auto m8 = engine.detect_lookalikes_raw("https://vortxmaill.test/signin/recovery");
    assert(!m8.empty());
    assert(m8[0].target_brand == "vortexmail");
    assert(m8[0].edit_distance == 2);
    assert(m8[0].is_typosquat_candidate == true);

    // Case-009: distance 0 authentic brand identity (is_typosquat_candidate must be false)
    auto m9 = engine.detect_lookalikes_raw("https://apexbank.test/dashboard/overview");
    assert(!m9.empty());
    assert(m9[0].target_brand == "apexbank");
    assert(m9[0].edit_distance == 0);
    assert(m9[0].is_typosquat_candidate == false);

    // Case-015: distance exceeds threshold (apexcooperativeunion.test -> dist > 2)
    auto m15 = engine.detect_lookalikes_raw("https://apexcooperativeunion.test/about/history", 2);
    assert(m15.empty() || !m15[0].is_typosquat_candidate);

    std::cout << "[PASSED] test_osa_transposition_and_synthetic_fixtures\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << " Running Edit Distance Unit Tests\n";
    std::cout << "========================================\n";

    test_pairwise_levenshtein_distance();
    test_similarity_ratio();
    test_brand_lookalike_detection();
    test_osa_transposition_and_synthetic_fixtures();

    std::cout << "========================================\n";
    std::cout << " ALL EDIT DISTANCE TESTS PASSED! \n";
    std::cout << "========================================\n";
    return 0;
}

