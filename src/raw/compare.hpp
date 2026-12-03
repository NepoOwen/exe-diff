#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace raw {
	// Block size used when the inputs are not PE files. Fixed-size blocks keep the
	// comparison linear and let a moved region resynchronise instead of cascading.
	constexpr uint32_t kBlockSize = 4096;

	enum class Op : uint8_t { Same, Changed, Added, Removed };
	const char* op_name(Op op);

	// One contiguous region. The segments of a Result cover both files in order.
	struct Segment {
		Op op;
		uint64_t old_off, new_off;	// where the region starts in each file
		uint64_t old_len, new_len;	// bytes in the region on each side (0 when absent)
		uint64_t diff_bytes;		// changed only: bytes that differ, including a length difference
	};

	struct Result {
		uint64_t old_size = 0, new_size = 0;
		uint64_t bytes_changed = 0;
		size_t blocks = 0, blocks_same = 0;
		std::vector<Segment> segments;

		bool identical() const;
		size_t count(Op op) const;
	};

	// Compares two files byte by byte, in blocks of kBlockSize. Blocks that moved
	// by a whole-block offset are resynchronised, so an insertion or deletion does
	// not turn everything after it into one large change.
	Result compare(const std::vector<uint8_t>& old_bytes, const std::vector<uint8_t>& new_bytes);
}
