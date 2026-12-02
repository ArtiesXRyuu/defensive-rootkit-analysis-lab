#pragma once

#include <limits>

inline constexpr int worksheet_invalid = (std::numeric_limits<int>::min)();
inline constexpr unsigned worksheet_max_items = 8;

#if defined(WORKSHEET_PE_EXPORTS)
#define WORKSHEET_PUBLIC __declspec(dllexport) __declspec(noinline)
#else
#define WORKSHEET_PUBLIC
#endif

extern "C" {
WORKSHEET_PUBLIC int lab_sum(const int* values, unsigned count);
WORKSHEET_PUBLIC const char* lab_grade(int score);
WORKSHEET_PUBLIC bool lab_valid_tag(const char* text);
WORKSHEET_PUBLIC int lab_evaluate(const int* values, unsigned count, const char* text);
}
