#include "worksheet.hpp"

namespace {
inline int adjust_score(const int sum) {
    return sum + 5;
}
}

int lab_sum(const int* values, const unsigned count) {
    if (values == nullptr || count == 0 || count > worksheet_max_items) {
        return worksheet_invalid;
    }

    int sum = 0;
    for (unsigned index = 0; index < count; ++index) {
        const int value = values[index];
        if (value < -100 || value > 100) {
            return worksheet_invalid;
        }
        sum += value;
    }
    return sum;
}

const char* lab_grade(const int score) {
    if (score == worksheet_invalid) {
        return "CLASSROOM INVALID";
    }
    if (score < 10) {
        return "CLASSROOM START";
    }
    if (score < 25) {
        return "CLASSROOM PRACTICE";
    }
    return "CLASSROOM READY";
}

bool lab_valid_tag(const char* text) {
    return text != nullptr && text[0] == 'L' && text[1] == 'A' && text[2] == 'B'
        && text[3] >= '0' && text[3] <= '9' && text[4] == '\0';
}

int lab_evaluate(const int* values, const unsigned count, const char* text) {
    if (!lab_valid_tag(text)) {
        return worksheet_invalid;
    }
    const int sum = lab_sum(values, count);
    if (sum == worksheet_invalid) {
        return worksheet_invalid;
    }
    return adjust_score(sum);
}
