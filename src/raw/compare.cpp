#include "src/raw/compare.hpp"
#include "src/util/hash.hpp"
#include <algorithm>

namespace raw {
	namespace {
		// How far a region may move and still be recognised as a move. Bigger values
		// find larger insertions and deletions, at the cost of a slower scan.
		constexpr size_t kResyncWindow = 16;

		uint64_t block_len(uint64_t file_size, size_t block) {
			uint64_t off = static_cast<uint64_t>(block) * kBlockSize;
			return off >= file_size ? 0 : std::min<uint64_t>(kBlockSize, file_size - off);
		}

		std::vector<uint64_t> block_hashes(const std::vector<uint8_t>& f) {
			size_t n = static_cast<size_t>((f.size() + kBlockSize - 1) / kBlockSize);
			std::vector<uint64_t> h(n);
			for (size_t i = 0; i < n; ++i) {
				uint64_t off = static_cast<uint64_t>(i) * kBlockSize;
				h[i] = util::hash_bytes(f.data() + off, static_cast<size_t>(block_len(f.size(), i)));
			}
			return h;
		}

		uint64_t differing_bytes(const std::vector<uint8_t>& a, uint64_t ao, uint64_t al,
			const std::vector<uint8_t>& b, uint64_t bo, uint64_t bl) {
			uint64_t common = std::min(al, bl);
			uint64_t n = al > bl ? al - bl : bl - al;
			for (uint64_t k = 0; k < common; ++k)
				if (a[ao + k] != b[bo + k]) ++n;
			return n;
		}
	}

	const char* op_name(Op op) {
		switch (op) {
		case Op::Same: return "same";
		case Op::Changed: return "changed";
		case Op::Added: return "added";
		case Op::Removed: return "removed";
		}
		return "same";
	}

	bool Result::identical() const {
		return old_size == new_size && bytes_changed == 0;
	}

	size_t Result::count(Op op) const {
		size_t n = 0;
		for (auto& s : segments) n += s.op == op;
		return n;
	}

	Result compare(const std::vector<uint8_t>& old_bytes, const std::vector<uint8_t>& new_bytes) {
		Result r;
		r.old_size = old_bytes.size();
		r.new_size = new_bytes.size();
		auto ha = block_hashes(old_bytes);
		auto hb = block_hashes(new_bytes);
		const size_t na = ha.size(), nb = hb.size();
		r.blocks = std::max(na, nb);

		auto match = [&](size_t i, size_t j) { return i < na && j < nb && ha[i] == hb[j]; };
		// A resynchronisation point needs two matching blocks (unless a side ends
		// there), so a repeated block cannot fake one.
		auto anchored = [&](size_t i, size_t j) {
			if (!match(i, j)) return false;
			return i + 1 >= na || j + 1 >= nb || ha[i + 1] == hb[j + 1];
		};

		auto add = [&](Op op, size_t i, size_t j, size_t old_blocks, size_t new_blocks) {
			Segment s{ op, static_cast<uint64_t>(i) * kBlockSize, static_cast<uint64_t>(j) * kBlockSize, 0, 0, 0 };
			for (size_t k = 0; k < old_blocks; ++k) s.old_len += block_len(r.old_size, i + k);
			for (size_t k = 0; k < new_blocks; ++k) s.new_len += block_len(r.new_size, j + k);
			if (op == Op::Changed)
				s.diff_bytes = differing_bytes(old_bytes, s.old_off, s.old_len, new_bytes, s.new_off, s.new_len);
			if (!r.segments.empty()) {
				auto& last = r.segments.back();
				if (last.op == op && last.old_off + last.old_len == s.old_off && last.new_off + last.new_len == s.new_off) {
					last.old_len += s.old_len;
					last.new_len += s.new_len;
					last.diff_bytes += s.diff_bytes;
					return;
				}
			}
			r.segments.push_back(s);
		};

		size_t i = 0, j = 0;
		while (i < na || j < nb) {
			if (i < na && j < nb && match(i, j)) {
				add(Op::Same, i, j, 1, 1);
				++r.blocks_same;
				++i;
				++j;
				continue;
			}
			if (i >= na) { add(Op::Added, i, j, 0, nb - j); break; }
			if (j >= nb) { add(Op::Removed, i, j, na - i, 0); break; }

			size_t skip_old = 0, skip_new = 0;
			for (size_t d = 1; d <= kResyncWindow; ++d) {
				if (i + d < na && anchored(i + d, j)) { skip_old = d; break; }
				if (j + d < nb && anchored(i, j + d)) { skip_new = d; break; }
			}
			if (skip_old) {
				add(Op::Removed, i, j, skip_old, 0);
				i += skip_old;
			} else if (skip_new) {
				add(Op::Added, i, j, 0, skip_new);
				j += skip_new;
			} else {
				add(Op::Changed, i, j, 1, 1);
				++i;
				++j;
			}
		}

		for (auto& s : r.segments) {
			switch (s.op) {
			case Op::Changed: r.bytes_changed += s.diff_bytes; break;
			case Op::Added: r.bytes_changed += s.new_len; break;
			case Op::Removed: r.bytes_changed += s.old_len; break;
			case Op::Same: break;
			}
		}
		return r;
	}
}
