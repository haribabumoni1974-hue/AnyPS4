// Deterministic mutation fuzzer for the AnyPS4 inspection engine.
//
//   anyps4-mutate <corpus-directory> <iterations> [seed] [--only-iteration N]
//
// This driver is the fallback when libFuzzer is unavailable (no Clang). It does
// not use coverage feedback: it mutates a seed corpus with structure-aware
// operators biased towards ELF fields, runs the full inspect -> text -> JSON
// pipeline, and reports anything that is not a clean ElfError rejection.
//
// The PRNG state for iteration N depends only on (seed, N), so a reported
// iteration can always be reproduced exactly with --only-iteration N.

#include "anyps4/elf64.hpp"
#include "anyps4/report.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

std::uint64_t splitmix64(std::uint64_t value) {
    value += 0x9e3779b97f4a7c15ULL;
    std::uint64_t mixed = value;
    mixed = (mixed ^ (mixed >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    mixed = (mixed ^ (mixed >> 27U)) * 0x94d049bb133111ebULL;
    return mixed ^ (mixed >> 31U);
}

struct Rng {
    std::uint64_t state{};

    std::uint64_t next() {
        state = splitmix64(state);
        return state;
    }
    std::size_t below(std::size_t limit) {
        return limit == 0 ? 0 : static_cast<std::size_t>(next() % limit);
    }
    bool chance(unsigned numerator, unsigned denominator) {
        return (next() % denominator) < numerator;
    }
};

// Values a malformed file is most likely to trip over.
std::uint64_t edge_value(std::size_t file_size, std::uint64_t random) {
    static const std::uint64_t fixed[] = {
        0ULL,          1ULL,          2ULL,          7ULL,          8ULL,
        16ULL,         24ULL,         40ULL,         56ULL,         64ULL,
        0x0000007fULL, 0x00000080ULL, 0x000000ffULL, 0x0000ffffULL, 0x00008000ULL,
        0x7fffffffULL, 0xffffffffULL, 0x7fffffffffffffffULL, 0xffffffffffffffffULL};
    switch (random % 4U) {
        case 0: return fixed[random % (sizeof(fixed) / sizeof(fixed[0]))];
        case 1: return static_cast<std::uint64_t>(file_size);
        case 2: return static_cast<std::uint64_t>(file_size) + 1U;
        default: return static_cast<std::uint64_t>(file_size) / 2U;
    }
}

void store(Bytes& bytes, std::size_t offset, std::uint64_t value, std::size_t width) {
    for (std::size_t index = 0; index < width && offset + index < bytes.size(); ++index)
        bytes[offset + index] = static_cast<std::uint8_t>((value >> (index * 8U)) & 0xffU);
}

void mutate(Bytes& bytes, const std::vector<Bytes>& corpus, Rng& rng) {
    static const std::size_t widths[] = {1, 2, 4, 8};
    const unsigned rounds = 1U + static_cast<unsigned>(rng.below(6));

    for (unsigned round = 0; round < rounds; ++round) {
        switch (rng.below(10)) {
            case 0: // flip a bit
                if (!bytes.empty()) {
                    const auto offset = rng.below(bytes.size());
                    bytes[offset] ^= static_cast<std::uint8_t>(1U << rng.below(8));
                }
                break;
            case 1: // arbitrary byte
                if (!bytes.empty()) bytes[rng.below(bytes.size())] = static_cast<std::uint8_t>(rng.next());
                break;
            case 2: { // edge value in a random field width
                if (bytes.size() < 2) break;
                const auto width = widths[rng.below(4)];
                const auto offset = rng.below(bytes.size() - std::min(width, bytes.size()) + 1);
                store(bytes, offset, edge_value(bytes.size(), rng.next()), std::min(width, bytes.size() - offset));
                break;
            }
            case 3: { // ELF header field (offsets 4..64) — high-value target
                static const std::size_t header_offsets[] = {4,  5,  6,  7,  8,  16, 18, 20,
                                                             24, 32, 40, 48, 52, 54, 56, 58,
                                                             60, 62};
                if (bytes.size() < 64) break;
                const auto offset = header_offsets[rng.below(sizeof(header_offsets) / sizeof(header_offsets[0]))];
                const auto width = widths[rng.below(4)];
                store(bytes, offset, edge_value(bytes.size(), rng.next()), width);
                break;
            }
            case 4: // truncate
                if (bytes.size() > 1) bytes.resize(1 + rng.below(bytes.size()));
                break;
            case 5: // grow
                if (bytes.size() < 262144) bytes.resize(bytes.size() + 1 + rng.below(512), 0);
                break;
            case 6: // splice from another seed
                if (!corpus.empty() && !bytes.empty()) {
                    const auto& other = corpus[rng.below(corpus.size())];
                    if (!other.empty()) {
                        const auto from = rng.below(other.size());
                        const auto length = std::min(other.size() - from, bytes.size() - rng.below(bytes.size()));
                        std::copy_n(other.begin() + static_cast<std::ptrdiff_t>(from),
                                    static_cast<std::ptrdiff_t>(length),
                                    bytes.begin() + static_cast<std::ptrdiff_t>(rng.below(bytes.size() - length + 1)));
                    }
                }
                break;
            case 7: // zero a run
                if (!bytes.empty()) {
                    const auto offset = rng.below(bytes.size());
                    const auto length = std::min<std::size_t>(1 + rng.below(64), bytes.size() - offset);
                    std::fill_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset),
                                static_cast<std::ptrdiff_t>(length), 0);
                }
                break;
            case 8: // copy a chunk over itself
                if (bytes.size() > 32) {
                    const auto from = rng.below(bytes.size() - 16);
                    const auto to = rng.below(bytes.size() - 16);
                    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(from), 16,
                                bytes.begin() + static_cast<std::ptrdiff_t>(to));
                }
                break;
            default: // set a byte to an interesting constant
                if (!bytes.empty()) {
                    static const std::uint8_t values[] = {0, 1, 0x7f, 0x80, 0xff};
                    bytes[rng.below(bytes.size())] = values[rng.below(sizeof(values))];
                }
                break;
        }
        if (bytes.empty()) bytes.push_back(0);
    }
}

// Runs the pipeline and returns an empty string on success, or a description of
// the finding. A clean rejection is success.
std::string run_once(const Bytes& bytes) {
    anyps4::ElfReport report;
    try {
        report = anyps4::inspect_elf64_bytes(bytes, "mutate.elf");
    } catch (const anyps4::ElfError&) {
        return {};
    } catch (const std::exception& error) {
        return std::string("unexpected exception type: ") + error.what();
    } catch (...) {
        return "unexpected non-standard exception";
    }

    const auto text = anyps4::to_text(report);
    const auto json = anyps4::to_json(report);
    if (text.empty()) return "empty text report";
    if (json.size() < 3 || json.front() != '{' || json.back() != '\n') return "malformed JSON framing";
    if (report.symbols.size() > bytes.size() / 24 + 1) return "symbol count exceeds input capacity";
    return {};
}

std::vector<Bytes> load_corpus(const std::filesystem::path& directory) {
    std::vector<Bytes> corpus;
    std::error_code error;
    for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
        if (!entry.is_regular_file()) continue;
        std::ifstream file(entry.path(), std::ios::binary | std::ios::ate);
        if (!file) continue;
        const auto size = file.tellg();
        if (size <= 0) continue;
        Bytes bytes(static_cast<std::size_t>(size));
        file.seekg(0);
        if (!file.read(reinterpret_cast<char*>(bytes.data()), size)) continue;
        corpus.push_back(std::move(bytes));
    }
    return corpus;
}

void save_finding(const std::filesystem::path& directory, std::uint64_t seed, std::uint64_t iteration,
                  const Bytes& bytes) {
    const auto name = "crash-" + std::to_string(seed) + "-" + std::to_string(iteration) + ".elf";
    std::ofstream file(directory / name, std::ios::binary);
    file.write(reinterpret_cast<const char*>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
    std::cout << "  saved " << (directory / name).string() << "\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: anyps4-mutate <corpus-directory> <iterations> [seed] "
                     "[--only-iteration N]\n";
        return 2;
    }

    const std::filesystem::path corpus_directory = argv[1];
    const std::uint64_t iterations = std::strtoull(argv[2], nullptr, 10);
    std::uint64_t seed = 0x414e595053340001ULL;
    std::uint64_t only_iteration = 0;
    bool single = false;

    for (int index = 3; index < argc; ++index) {
        const std::string argument = argv[index];
        if (argument == "--only-iteration" && index + 1 < argc) {
            only_iteration = std::strtoull(argv[++index], nullptr, 10);
            single = true;
            --index; // keep the loop coherent if more arguments follow
            ++index;
        } else if (index == 3) {
            seed = std::strtoull(argv[index], nullptr, 10);
        }
    }

    const auto corpus = load_corpus(corpus_directory);
    if (corpus.empty()) {
        std::cerr << "no corpus files in " << corpus_directory.string() << "\n";
        return 2;
    }

    std::cout << "corpus: " << corpus.size() << " seeds from " << corpus_directory.string() << "\n"
              << "seed: " << seed << ", iterations: " << (single ? 1 : iterations) << "\n";

    const auto started = std::chrono::steady_clock::now();
    std::uint64_t findings = 0;
    std::uint64_t executed = 0;

    const std::uint64_t first = single ? only_iteration : 0;
    const std::uint64_t last = single ? only_iteration + 1 : iterations;

    for (std::uint64_t iteration = first; iteration < last; ++iteration) {
        Rng rng{splitmix64(seed ^ (iteration * 0x9e3779b97f4a7c15ULL))};
        Bytes bytes = corpus[rng.below(corpus.size())];
        mutate(bytes, corpus, rng);

        const auto finding = run_once(bytes);
        ++executed;
        if (!finding.empty()) {
            ++findings;
            std::cout << "FINDING at iteration " << iteration << ": " << finding << "\n";
            save_finding(corpus_directory, seed, iteration, bytes);
        }
        if (!single && executed % 50000 == 0) {
            const auto elapsed = std::chrono::duration<double>(
                                     std::chrono::steady_clock::now() - started)
                                     .count();
            std::cout << "  " << executed << " execs, " << static_cast<std::uint64_t>(executed / elapsed)
                      << " exec/s, " << findings << " findings\n";
        }
    }

    const auto elapsed =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    std::cout << "done: " << executed << " execs in " << elapsed << " s ("
              << static_cast<std::uint64_t>(executed / (elapsed > 0 ? elapsed : 1)) << " exec/s), "
              << findings << " findings\n";
    return findings == 0 ? 0 : 1;
}
