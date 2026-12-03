#include "tests/test.hpp"
#include "src/pe/image.hpp"
#include "src/raw/compare.hpp"
#include "src/raw/report.hpp"
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <sstream>

namespace fs = std::filesystem;

namespace {
	std::vector<uint8_t> blocks(std::initializer_list<int> values) {
		std::vector<uint8_t> v;
		for (int x : values) v.insert(v.end(), raw::kBlockSize, static_cast<uint8_t>(x));
		return v;
	}

	std::string slurp(const fs::path& p) {
		std::ifstream f(p, std::ios::binary);
		std::stringstream ss;
		ss << f.rdbuf();
		return ss.str();
	}

	std::vector<std::string> split_lines(const std::string& s) {
		std::vector<std::string> out;
		std::stringstream ss(s);
		for (std::string l; std::getline(ss, l);) out.push_back(l);
		return out;
	}
}

TEST(raw_identical_files) {
	auto a = blocks({ 1, 2, 3 });
	auto r = raw::compare(a, a);
	CHECK(r.identical());
	CHECK(r.bytes_changed == 0);
	CHECK(r.blocks == 3);
	CHECK(r.blocks_same == 3);
	CHECK(r.count(raw::Op::Same) == 1);
	CHECK(r.count(raw::Op::Changed) == 0);
}

TEST(raw_one_block_changed) {
	auto a = blocks({ 1, 2, 3 });
	auto b = blocks({ 1, 9, 3 });
	auto r = raw::compare(a, b);
	CHECK(!r.identical());
	CHECK(r.count(raw::Op::Changed) == 1);
	CHECK(r.count(raw::Op::Added) == 0);
	CHECK(r.count(raw::Op::Same) == 2);
	CHECK(r.bytes_changed == raw::kBlockSize);
	bool found = false;
	for (auto& s : r.segments) {
		if (s.op != raw::Op::Changed) continue;
		found = true;
		CHECK(s.old_off == raw::kBlockSize);
		CHECK(s.new_off == raw::kBlockSize);
		CHECK(s.old_len == raw::kBlockSize);
	}
	CHECK(found);
}

TEST(raw_single_byte_change_counts_one) {
	auto a = blocks({ 1, 2, 3 });
	auto b = a;
	b[raw::kBlockSize + 7] ^= 0xFF;
	auto r = raw::compare(a, b);
	CHECK(r.bytes_changed == 1);
	CHECK(r.count(raw::Op::Changed) == 1);
	for (auto& s : r.segments)
		if (s.op == raw::Op::Changed) CHECK(s.diff_bytes == 1);
}

TEST(raw_block_insert_resyncs) {
	auto a = blocks({ 1, 2, 3 });
	auto b = blocks({ 1, 0xAA, 2, 3 });
	auto r = raw::compare(a, b);
	CHECK(r.count(raw::Op::Added) == 1);
	CHECK(r.count(raw::Op::Removed) == 0);
	CHECK(r.count(raw::Op::Same) == 2);
	CHECK(r.count(raw::Op::Changed) == 0);
	CHECK(r.bytes_changed == raw::kBlockSize);
	CHECK(r.segments.size() == 3);
	if (r.segments.size() == 3) {
		CHECK(r.segments[0].op == raw::Op::Same && r.segments[0].old_off == 0);
		CHECK(r.segments[1].op == raw::Op::Added && r.segments[1].new_off == raw::kBlockSize);
		CHECK(r.segments[2].op == raw::Op::Same && r.segments[2].old_off == raw::kBlockSize && r.segments[2].old_len == 2 * raw::kBlockSize);
	}
}

TEST(raw_block_delete_resyncs) {
	auto a = blocks({ 1, 0xAA, 2, 3 });
	auto b = blocks({ 1, 2, 3 });
	auto r = raw::compare(a, b);
	CHECK(r.count(raw::Op::Removed) == 1);
	CHECK(r.count(raw::Op::Added) == 0);
	CHECK(r.count(raw::Op::Same) == 2);
	CHECK(r.bytes_changed == raw::kBlockSize);
}

TEST(raw_unaligned_insert_does_not_resync) {
	auto a = blocks({ 1, 2, 3 });
	auto b = a;
	b.insert(b.begin() + 2 * raw::kBlockSize, 100, 0x77);
	auto r = raw::compare(a, b);
	CHECK(r.count(raw::Op::Same) == 1);
	CHECK(r.count(raw::Op::Changed) >= 1);
	CHECK(!r.identical());
}

TEST(raw_tail_growth) {
	auto a = blocks({ 1, 2 });
	auto b = a;
	b.insert(b.end(), 100, 0x33);
	auto r = raw::compare(a, b);
	CHECK(r.count(raw::Op::Same) == 1);
	CHECK(r.count(raw::Op::Added) == 1);
	CHECK(r.bytes_changed == 100);
	for (auto& s : r.segments)
		if (s.op == raw::Op::Added) CHECK(s.new_len == 100);
}

TEST(raw_move_within_window) {
	auto a = blocks({ 1, 2, 3 });
	auto b = blocks({ 1, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 2, 3 });
	auto r = raw::compare(a, b);
	CHECK(r.count(raw::Op::Added) == 1);
	CHECK(r.count(raw::Op::Same) == 2);
	for (auto& s : r.segments)
		if (s.op == raw::Op::Added) CHECK(s.new_len == 8 * raw::kBlockSize);
}

TEST(raw_empty_inputs) {
	std::vector<uint8_t> none;
	auto r = raw::compare(none, none);
	CHECK(r.identical());
	CHECK(r.blocks == 0);
	CHECK(r.segments.empty());
}

TEST(raw_empty_vs_data) {
	std::vector<uint8_t> none;
	auto b = blocks({ 1 });
	auto r = raw::compare(none, b);
	CHECK(!r.identical());
	CHECK(r.count(raw::Op::Added) == 1);
	CHECK(r.bytes_changed == raw::kBlockSize);
}

TEST(raw_pe_detection) {
	CHECK(!pe::looks_like_pe({}));
	CHECK(!pe::looks_like_pe({ 'M', 'Z' }));
	std::vector<uint8_t> f(0x80, 0);
	f[0] = 'M'; f[1] = 'Z'; f[0x3c] = 0x40; f[0x40] = 'P'; f[0x41] = 'E';
	CHECK(pe::looks_like_pe(f));
	f[0x40] = 'X';
	CHECK(!pe::looks_like_pe(f));
}

TEST(raw_report_writes_files) {
	auto dir = fs::temp_directory_path() / "exediff_tests" / "raw";
	std::error_code ec;
	fs::remove_all(dir, ec);
	fs::create_directories(dir);
	auto a = blocks({ 1, 2, 3 });
	auto b = blocks({ 1, 5, 3, 7 });
	auto r = raw::compare(a, b);
	std::string err;
	CHECK(raw::write_reports(dir.c_str(), a, b, r, L"old.bin", L"new.bin", err));
	auto agent = slurp(dir / "agent.md");
	auto full = slurp(dir / "report-do-not-read-in-full.md");
	auto html = slurp(dir / "report.html");
	auto csv = slurp(dir / "map.csv");
	auto pair = slurp(dir / "pair.txt");
	CHECK(agent.find("exediff binary summary") != std::string::npos);
	CHECK(agent.find("not PE files") != std::string::npos);
	CHECK(agent.find("Largest changed regions") != std::string::npos);
	CHECK(full.find("## changed 0x1000") != std::string::npos);
	CHECK(full.find("## added 0x3000") != std::string::npos);
	CHECK(html.find("byte-level diff") != std::string::npos);
	CHECK(csv.rfind("status,old_offset,new_offset,old_size,new_size,diff_bytes\n", 0) == 0);
	CHECK(csv.find("changed,0x1000,0x1000") != std::string::npos);
	CHECK(csv.find("added,") != std::string::npos);
	CHECK(pair.find("old_exe=old.bin") != std::string::npos);
	CHECK(pair.find("new_exe=new.bin") != std::string::npos);

	auto lines = split_lines(full);
	size_t with_ranges = 0;
	std::stringstream ss(agent);
	for (std::string l; std::getline(ss, l);) {
		auto at = l.find("full report lines ");
		if (at == std::string::npos) continue;
		size_t first = 0, last = 0;
		CHECK(std::sscanf(l.c_str() + at, "full report lines %zu-%zu", &first, &last) == 2);
		CHECK(first >= 1 && last >= first && last <= lines.size());
		if (first >= 1 && first <= lines.size()) CHECK(lines[first - 1].rfind("## ", 0) == 0);
		++with_ranges;
	}
	CHECK(with_ranges == 2);
}
