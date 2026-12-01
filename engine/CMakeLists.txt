cmake_minimum_required(VERSION 3.15)
project(PhishTraceDSAEngine LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(src)

# Core source files
set(CORE_SOURCES
    src/url_parser.cpp
    src/trie.cpp
    src/hash_lookup.cpp
    src/edit_distance.cpp
)

# Main Detection Engine
add_executable(phishtrace_engine src/main.cpp ${CORE_SOURCES})

# Unit Tests
add_executable(test_trie tests/test_trie.cpp src/url_parser.cpp src/trie.cpp)
add_executable(test_hash_lookup tests/test_hash_lookup.cpp src/url_parser.cpp src/hash_lookup.cpp)
add_executable(test_edit_distance tests/test_edit_distance.cpp src/url_parser.cpp src/edit_distance.cpp)
add_executable(test_integration tests/test_integration.cpp ${CORE_SOURCES})
add_executable(test_percent_decoding tests/test_percent_decoding.cpp ${CORE_SOURCES})

enable_testing()
add_test(NAME TrieTests COMMAND test_trie)
add_test(NAME HashLookupTests COMMAND test_hash_lookup)
add_test(NAME EditDistanceTests COMMAND test_edit_distance)
add_test(NAME IntegrationTests COMMAND test_integration)
add_test(NAME PercentDecodingTests COMMAND test_percent_decoding)

