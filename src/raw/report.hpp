#pragma once
#include "src/raw/compare.hpp"
#include <string>
#include <vector>

namespace raw {
	// Writes report.html, map.csv, pair.txt, agent.md and
	// report-do-not-read-in-full.md for a byte-level comparison.
	bool write_reports(const wchar_t* dir, const std::vector<uint8_t>& old_bytes, const std::vector<uint8_t>& new_bytes,
		const Result& r, const std::wstring& old_path, const std::wstring& new_path, std::string& err);
}
