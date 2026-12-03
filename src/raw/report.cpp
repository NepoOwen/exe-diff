#include "src/raw/report.hpp"
#include "src/report/html.hpp"
#include "src/report/markdown.hpp"
#include "src/report/pair.hpp"
#include "src/util/md5.hpp"
#include "src/util/wide.hpp"
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <unordered_set>

namespace raw {
	namespace {
		constexpr size_t kTopRegions = 100, kHtmlRegions = 200, kFullRegions = 2000, kPreviews = 20, kPreviewBytes = 32;

		std::string fmt(const char* f, auto... v) {
			char buf[512];
			std::snprintf(buf, sizeof(buf), f, v...);
			return buf;
		}

		std::string off_text(uint64_t off) { return fmt("0x%llX", static_cast<unsigned long long>(off)); }

		std::string range_text(uint64_t off, uint64_t len) {
			return len ? off_text(off) + "-" + off_text(off + len - 1) : off_text(off);
		}

		std::string size_text(uint64_t n) {
			if (n >= 1024ull * 1024 * 1024) return fmt("%llu bytes (%.2f GB)", static_cast<unsigned long long>(n), n / 1073741824.0);
			if (n >= 1024ull * 1024) return fmt("%llu bytes (%.1f MB)", static_cast<unsigned long long>(n), n / 1048576.0);
			if (n >= 1024) return fmt("%llu bytes (%.1f KB)", static_cast<unsigned long long>(n), n / 1024.0);
			return fmt("%llu bytes", static_cast<unsigned long long>(n));
		}

		uint64_t weight(const Segment& s) { return s.old_len + s.new_len; }

		std::string hex_preview(const std::vector<uint8_t>& f, uint64_t off, uint64_t len) {
			std::string s;
			for (uint64_t k = 0; k < len; ++k) s += fmt("%02X ", f[static_cast<size_t>(off + k)]);
			if (!s.empty()) s.pop_back();
			return s;
		}

		size_t newlines(const std::string& s, size_t from) { return static_cast<size_t>(std::count(s.begin() + from, s.end(), '\n')); }

		bool write_file(const std::filesystem::path& path, const std::string& text, std::string& err) {
			FILE* f = _wfopen(path.c_str(), L"wb");
			bool ok = f && std::fwrite(text.data(), 1, text.size(), f) == text.size();
			if (f) ok &= std::fclose(f) == 0;
			if (!ok) err = "cannot write " + util::narrow(path.wstring());
			return ok;
		}

		struct Info { const Segment* s; size_t first, last; };

		void entry_md(std::string& o, const Segment& s, bool preview,
			const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
			o += "## ";
			o += op_name(s.op);
			o += " " + off_text(s.op == Op::Added ? s.new_off : s.old_off) + "\n";
			if (s.op == Op::Added) o += "- new " + range_text(s.new_off, s.new_len) + " (" + size_text(s.new_len) + ")\n";
			else if (s.op == Op::Removed) o += "- old " + range_text(s.old_off, s.old_len) + " (" + size_text(s.old_len) + ")\n";
			else o += "- old " + range_text(s.old_off, s.old_len) + " (" + size_text(s.old_len) + ") -> new " +
				range_text(s.new_off, s.new_len) + " (" + size_text(s.new_len) + "), " +
				fmt("%llu bytes differ", static_cast<unsigned long long>(s.diff_bytes)) + "\n";
			if (preview) {
				if (s.op != Op::Added && s.old_len)
					o += "- old bytes: `" + hex_preview(a, s.old_off, std::min<uint64_t>(kPreviewBytes, s.old_len)) + "`\n";
				if (s.op != Op::Removed && s.new_len)
					o += "- new bytes: `" + hex_preview(b, s.new_off, std::min<uint64_t>(kPreviewBytes, s.new_len)) + "`\n";
			}
			o += "\n";
		}
	}

	bool write_reports(const wchar_t* dir, const std::vector<uint8_t>& old_bytes, const std::vector<uint8_t>& new_bytes,
		const Result& r, const std::wstring& old_path, const std::wstring& new_path, std::string& err) {
		auto base = std::filesystem::path(dir);
		const std::string old_shown = util::narrow(old_path), new_shown = util::narrow(new_path);
		const std::string old_md5 = util::md5_hex(old_bytes.data(), old_bytes.size());
		const std::string new_md5 = util::md5_hex(new_bytes.data(), new_bytes.size());

		std::vector<const Segment*> regions;
		for (auto& s : r.segments)
			if (s.op != Op::Same) regions.push_back(&s);

		std::vector<const Segment*> by_size = regions;
		std::stable_sort(by_size.begin(), by_size.end(), [](auto* x, auto* y) { return weight(*x) > weight(*y); });
		std::unordered_set<const Segment*> previews(by_size.begin(), by_size.begin() + std::min(kPreviews, by_size.size()));

		const uint64_t largest = std::max(r.old_size, r.new_size);
		const double pct = largest ? 100.0 * static_cast<double>(r.bytes_changed) / static_cast<double>(largest) : 0.0;
		const std::string counts = fmt("%zu same, %zu changed, %zu added, %zu removed", r.count(Op::Same), r.count(Op::Changed),
			r.count(Op::Added), r.count(Op::Removed));

		std::string meta;
		meta += "- old: " + old_shown + " (" + size_text(r.old_size) + ", md5 " + old_md5 + ")\n";
		meta += "- new: " + new_shown + " (" + size_text(r.new_size) + ", md5 " + new_md5 + ")\n";
		meta += fmt("- mode: byte diff in %u-byte blocks (not PE files: no functions, no decompiled C, no assembly)\n", kBlockSize);
		meta += "- blocks: " + std::to_string(r.blocks) + (r.blocks == 1 ? " block" : " blocks") + " of up to " +
			std::to_string(kBlockSize) + " bytes; " + std::to_string(r.blocks_same) + " identical\n";
		meta += "- regions: " + counts + "\n";
		meta += fmt("- bytes changed: %llu of %llu (%.1f%%)\n", static_cast<unsigned long long>(r.bytes_changed),
			static_cast<unsigned long long>(largest), pct);

		std::string f;
		f += "# exediff binary report\n\n";
		f += "These inputs are not PE files, so there is no function, C or assembly diff: the files are compared byte by byte ";
		f += fmt("in %u-byte blocks. `%s` next to this file has the summary and the largest regions.\n\n", kBlockSize, report::kAgentMarkdown);
		f += meta + "\n";

		std::vector<Info> infos;
		size_t line = newlines(f, 0);
		for (size_t k = 0; k < regions.size() && k < kFullRegions; ++k) {
			size_t at = f.size();
			entry_md(f, *regions[k], previews.count(regions[k]) != 0, old_bytes, new_bytes);
			infos.push_back({ regions[k], line + 1, line + newlines(f, at) });
			line = infos.back().last;
		}
		if (regions.size() > kFullRegions) f += fmt("- %zu more regions are only counted, see map.csv\n", regions.size() - kFullRegions);

		std::string a;
		a += "# exediff binary summary\n\n";
		a += "This is a byte-level summary of two files that are not PE files, small enough to read whole. ";
		a += fmt("Every detail is in `%s` next to this file (%zu lines).\n\n", report::kFullMarkdown, line);
		a += meta + "\n";
		a += "## How to read the full report\n\n";
		a += "- One entry per changed region, starting with a line `## <kind> <offset>`. The kinds are `changed`, `added` and `removed`.\n";
		a += "- Blocks are 4096 bytes. A changed region can span many blocks; an added or removed region means the bytes moved by a whole block, so the rest of the file resynchronises instead of counting as changed.\n";
		a += "- Offsets are file offsets, not virtual addresses: these are raw files.\n";
		a += "- A changed region may differ in only a few bytes; use the diff byte count to judge the change.\n";
		a += "- Only an insertion or deletion of whole blocks can be resynchronised; a shift that is not a multiple of 4096 bytes makes every later block differ, so the tail is reported as changed.\n";
		if (!regions.empty()) {
			a += "\n## Largest changed regions";
			a += by_size.size() > kTopRegions ? fmt(" (%zu of %zu)\n\n", kTopRegions, by_size.size()) : fmt(" (all %zu)\n\n", by_size.size());
			for (size_t k = 0; k < by_size.size() && k < kTopRegions; ++k) {
				auto& s = *by_size[k];
				const Info* info = nullptr;
				for (auto& i : infos)
					if (i.s == &s) { info = &i; break; }
				a += "- `" + off_text(s.op == Op::Added ? s.new_off : s.old_off) + "` " + op_name(s.op) + ", " + size_text(weight(s));
				if (s.op == Op::Changed) a += fmt(", %llu bytes differ", static_cast<unsigned long long>(s.diff_bytes));
				if (info) a += fmt(", full report lines %zu-%zu", info->first, info->last);
				a += "\n";
			}
		}

		std::string html;
		html += "<!doctype html><meta charset=\"utf-8\"><title>exediff binary report</title>\n";
		html += "<style>body{margin:0;padding:16px;font:14px/1.45 -apple-system,Segoe UI,sans-serif;";
		html += "background:#fff;color:#1f2328}@media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}";
		html += "th,td{border-color:#3d444d}}h1{font-size:20px;margin:0 0 8px}.meta{color:#59636e;margin:2px 0}";
		html += ".warn{border:1px solid #cf222e;color:#cf222e;padding:6px 10px;border-radius:6px;margin:8px 0}";
		html += "table{border-collapse:collapse;margin:10px 0}th,td{border-bottom:1px solid #d1d9e0;padding:3px 12px 3px 0;";
		html += "text-align:left;font-family:Consolas,monospace;font-size:12px}</style>\n";
		html += "<h1>exediff binary report</h1>\n";
		html += "<div class=\"warn\">These inputs are not PE files, so this is a byte-level diff in " + std::to_string(kBlockSize) +
			"-byte blocks: there are no functions, no decompiled C and no assembly.</div>\n";
		html += "<div class=\"meta\">old: " + report::escape(old_shown) + " (" + report::escape(size_text(r.old_size)) + ", md5 " + old_md5 + ")</div>\n";
		html += "<div class=\"meta\">new: " + report::escape(new_shown) + " (" + report::escape(size_text(r.new_size)) + ", md5 " + new_md5 + ")</div>\n";
		html += "<div class=\"meta\">regions: " + report::escape(counts) + "</div>\n";
		html += "<div class=\"meta\">bytes changed: " + fmt("%llu of %llu (%.1f%%)", static_cast<unsigned long long>(r.bytes_changed),
			static_cast<unsigned long long>(largest), pct) + "</div>\n";
		html += "<table><tr><th>kind</th><th>old offset</th><th>new offset</th><th>old size</th><th>new size</th><th>bytes differ</th></tr>\n";
		for (size_t k = 0; k < by_size.size() && k < kHtmlRegions; ++k) {
			auto& s = *by_size[k];
			html += "<tr><td>" + std::string(op_name(s.op)) + "</td><td>" + off_text(s.old_off) + "</td><td>" + off_text(s.new_off) +
				"</td><td>" + std::to_string(s.old_len) + "</td><td>" + std::to_string(s.new_len) + "</td><td>" +
				std::to_string(s.diff_bytes) + "</td></tr>\n";
		}
		html += "</table>\n";

		std::string csv = "status,old_offset,new_offset,old_size,new_size,diff_bytes\n";
		for (auto* s : regions)
			csv += std::string(op_name(s->op)) + "," + off_text(s->old_off) + "," + off_text(s->new_off) + "," +
				std::to_string(s->old_len) + "," + std::to_string(s->new_len) + "," + std::to_string(s->diff_bytes) + "\n";

		report::PairSide os{ old_path, r.old_size, old_md5, L"" };
		report::PairSide ns{ new_path, r.new_size, new_md5, L"" };
		return write_file(base / L"report.html", html, err)
			&& write_file(base / L"map.csv", csv, err)
			&& report::write_pair_txt((base / L"pair.txt").c_str(), os, ns, err)
			&& write_file(base / report::kAgentMarkdown, a, err)
			&& write_file(base / report::kFullMarkdown, f, err);
	}
}
