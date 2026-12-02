#include "worksheet.hpp"

#include <cstdio>

int main() {
    constexpr int observations[]{4, 8, 11};
    const int score = lab_evaluate(observations, 3, "LAB7");
    const char* grade = lab_grade(score);
    std::printf("CLASSROOM WORKSHEET score=%d grade=%s\n", score, grade);
    return score == worksheet_invalid ? 1 : 0;
}
