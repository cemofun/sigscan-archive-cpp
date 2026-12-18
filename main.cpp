#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <miniz.h>

namespace fs = std::filesystem;
using Bytes = std::vector<unsigned char>;

struct Finding {
    std::string path;
    std::vector<std::uint64_t> offsets;
};

struct Stats {
    std::uint64_t files = 0;
    std::uint64_t infected = 0;
    std::uint64_t matches = 0;
    std::uint64_t errors = 0;
};

std::vector<std::uint64_t> findAll(const Bytes& data, const std::string& sig) {
    std::vector<std::uint64_t> result;
    if (sig.empty() || data.size() < sig.size()) return result;
    std::vector<std::size_t> shift(256, sig.size());
    for (std::size_t i = 0; i + 1 < sig.size(); ++i)
        shift[static_cast<unsigned char>(sig[i])] = sig.size() - 1 - i;
    std::size_t pos = 0;
    while (pos + sig.size() <= data.size()) {
        std::size_t j = sig.size();
        while (j > 0 && data[pos + j - 1] == static_cast<unsigned char>(sig[j - 1])) --j;
        if (j == 0) {
            result.push_back(static_cast<std::uint64_t>(pos));
            ++pos;
        } else {
            pos += shift[data[pos + sig.size() - 1]];
        }
    }
    return result;
}

bool isZip(const unsigned char* data, std::size_t size) {
    return size >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4;
}

std::string csvQuote(const std::string& value) {
    std::string out = "\"";
    for (char c : value) {
        if (c == '"') out += "\"\"";
        else out += c;
    }
    return out + '"';
}

class Scanner {
public:
    Scanner(std::string signature, std::size_t depth, std::size_t blockSize)
        : sig_(std::move(signature)), maxDepth_(depth), blockSize_(blockSize) {
        if (sig_.empty()) throw std::runtime_error("Signature must not be empty");
        if (blockSize_ == 0) throw std::runtime_error("Block size must be positive");
    }

    void scanPath(const fs::path& path) {
        std::error_code ec;
        if (!fs::exists(path, ec) || ec) throw std::runtime_error("Path does not exist: " + path.string());
        if (fs::is_directory(path, ec)) {
            fs::recursive_directory_iterator it(path, fs::directory_options::skip_permission_denied, ec), end;
            if (ec) { reportError(path.string(), ec.message()); return; }
            for (; it != end; it.increment(ec)) {
                if (ec) { reportError(path.string(), ec.message()); ec.clear(); continue; }
                std::error_code typeEc;
                if (it->is_regular_file(typeEc)) scanFile(it->path());
                else if (typeEc) reportError(it->path().string(), typeEc.message());
            }
        } else if (fs::is_regular_file(path, ec)) {
            scanFile(path);
        } else {
            throw std::runtime_error("Path is not a regular file or directory: " + path.string());
        }
    }

    const Stats& stats() const { return stats_; }
    const std::vector<Finding>& findings() const { return findings_; }

    void writeCsv(const fs::path& path) const {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("Cannot open CSV report: " + path.string());
        out << "path;offsets\n";
        for (const auto& f : findings_) {
            out << csvQuote(f.path) << ';' << csvQuote(joinOffsets(f.offsets)) << '\n';
        }
        if (!out) throw std::runtime_error("Cannot write CSV report: " + path.string());
    }

private:
    static constexpr std::uint64_t maxEntrySize_ = 256ull * 1024 * 1024;
    std::string sig_;
    std::size_t maxDepth_;
    std::size_t blockSize_;
    Stats stats_;
    std::vector<Finding> findings_;

    static std::string joinOffsets(const std::vector<std::uint64_t>& offsets) {
        std::string s;
        for (std::size_t i = 0; i < offsets.size(); ++i) {
            if (i) s += ' ';
            s += std::to_string(offsets[i]);
        }
        return s;
    }

    void reportError(const std::string& path, const std::string& message) {
        ++stats_.errors;
        std::cerr << "Error: " << path << ": " << message << '\n';
    }

    void addFinding(const std::string& path, std::vector<std::uint64_t> offsets) {
        if (offsets.empty()) return;
        ++stats_.infected;
        stats_.matches += offsets.size();
        findings_.push_back({path, std::move(offsets)});
    }

    std::vector<std::uint64_t> findFile(const fs::path& path) {
        std::ifstream in(path, std::ios::binary);
        if (!in) throw std::runtime_error("Cannot open file");
        std::vector<std::uint64_t> result;
        Bytes tail;
        std::uint64_t filePosition = 0;
        std::uint64_t minimumStart = 0;
        Bytes block(blockSize_);
        for (;;) {
            in.read(reinterpret_cast<char*>(block.data()), static_cast<std::streamsize>(block.size()));
            const std::size_t got = static_cast<std::size_t>(in.gcount());
            Bytes buffer;
            buffer.reserve(tail.size() + got);
            buffer.insert(buffer.end(), tail.begin(), tail.end());
            buffer.insert(buffer.end(), block.begin(), block.begin() + static_cast<std::ptrdiff_t>(got));
            const std::uint64_t bufferStart = filePosition - tail.size();
            for (std::uint64_t local : findAll(buffer, sig_)) {
                const std::uint64_t absolute = bufferStart + local;
                if (absolute >= minimumStart) result.push_back(absolute);
            }
            filePosition += got;
            const bool done = in.eof();
            if (in.bad() || (in.fail() && !in.eof())) throw std::runtime_error("Read failure");
            if (done || got == 0) break;
            const std::size_t keep = std::min(sig_.size() - 1, buffer.size());
            tail.assign(buffer.end() - static_cast<std::ptrdiff_t>(keep), buffer.end());
            minimumStart = filePosition >= sig_.size() ? filePosition - sig_.size() + 1 : 0;
        }
        return result;
    }

    void scanFile(const fs::path& path) {
        try {
            std::ifstream in(path, std::ios::binary);
            if (!in) throw std::runtime_error("Cannot open file");
            unsigned char head[4]{};
            in.read(reinterpret_cast<char*>(head), 4);
            const std::size_t got = static_cast<std::size_t>(in.gcount());
            in.close();
            if (isZip(head, got)) scanZipFile(path, 0, path.string());
            else {
                ++stats_.files;
                addFinding(path.string(), findFile(path));
            }
        } catch (const std::exception& e) { reportError(path.string(), e.what()); }
    }

    void scanZipFile(const fs::path& path, std::size_t depth, const std::string& display) {
        mz_zip_archive zip{};
        if (!mz_zip_reader_init_file(&zip, path.string().c_str(), 0))
            throw std::runtime_error("Cannot read ZIP archive");
        struct Guard { mz_zip_archive* z; ~Guard() { mz_zip_reader_end(z); } } guard{&zip};
        scanZipEntries(zip, depth, display);
    }

    void scanZipMemory(const unsigned char* data, std::size_t size, std::size_t depth, const std::string& display) {
        mz_zip_archive zip{};
        if (!mz_zip_reader_init_mem(&zip, data, size, 0))
            throw std::runtime_error("Cannot read nested ZIP archive");
        struct Guard { mz_zip_archive* z; ~Guard() { mz_zip_reader_end(z); } } guard{&zip};
        scanZipEntries(zip, depth, display);
    }

    void scanZipEntries(mz_zip_archive& zip, std::size_t depth, const std::string& display) {
        const mz_uint count = mz_zip_reader_get_num_files(&zip);
        for (mz_uint i = 0; i < count; ++i) {
            mz_zip_archive_file_stat st{};
            if (!mz_zip_reader_file_stat(&zip, i, &st)) {
                reportError(display, "Cannot read ZIP entry metadata");
                continue;
            }
            if (st.m_is_directory) continue;
            const std::string entryPath = display + "!" + st.m_filename;
            ++stats_.files;
            if (st.m_uncomp_size > maxEntrySize_ || st.m_uncomp_size > static_cast<mz_uint64>(SIZE_MAX)) {
                reportError(entryPath, "Entry exceeds 256 MiB safety limit");
                continue;
            }
            size_t size = 0;
            void* raw = mz_zip_reader_extract_to_heap(&zip, i, &size, 0);
            if (!raw) { reportError(entryPath, "Cannot extract ZIP entry"); continue; }
            std::unique_ptr<void, void(*)(void*)> data(raw, mz_free);
            const auto* bytes = static_cast<const unsigned char*>(raw);
            if (isZip(bytes, size)) {
                if (depth < maxDepth_) {
                    try { scanZipMemory(bytes, size, depth + 1, entryPath); }
                    catch (const std::exception& e) { reportError(entryPath, e.what()); }
                }
            } else {
                addFinding(entryPath, findAll(Bytes(bytes, bytes + size), sig_));
            }
        }
    }
};

void printHelp() {
    std::cout << "Usage: sigscan <path> [--sig STRING] [--depth N] [--report file.csv] [--block N] [-h|--help]\n"
                 "Searches files and ZIP entries for an exact byte signature.\n";
}

int main(int argc, char* argv[]) {
    if (argc == 2 && (std::string(argv[1]) == "-h" || std::string(argv[1]) == "--help")) {
        printHelp(); return 0;
    }
    if (argc < 2) { printHelp(); return 2; }
    try {
        fs::path path = argv[1];
        std::string sig = "TMP{VIRUS}";
        std::size_t depth = 3, blockSize = 64 * 1024;
        fs::path report;
        for (int i = 2; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--sig" && i + 1 < argc) sig = argv[++i];
            else if (arg == "--depth" && i + 1 < argc) depth = static_cast<std::size_t>(std::stoul(argv[++i]));
            else if (arg == "--report" && i + 1 < argc) report = argv[++i];
            else if (arg == "--block" && i + 1 < argc) blockSize = static_cast<std::size_t>(std::stoull(argv[++i]));
            else if (arg == "-h" || arg == "--help") { printHelp(); return 0; }
            else throw std::runtime_error("Unknown or incomplete option: " + arg);
        }
        const auto started = std::chrono::steady_clock::now();
        Scanner scanner(sig, depth, blockSize);
        scanner.scanPath(path);
        if (!report.empty()) scanner.writeCsv(report);
// Print findings and summary in a stable, readable format.
        for (const auto& f : scanner.findings()) {
            std::cout << f.path << " :";
            for (auto offset : f.offsets) std::cout << ' ' << offset;
            std::cout << '\n';
        }
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
        const auto& s = scanner.stats();
        std::cout << "Files checked: " << s.files << "\nInfected files: " << s.infected
                  << "\nMatches: " << s.matches << "\nErrors: " << s.errors
                  << "\nElapsed: " << elapsed << " ms\n";
        return s.errors ? 2 : (s.infected ? 1 : 0);
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << '\n';
        return 2;
    }
}
