#include "worksheet.hpp"

#include <cstdio>
#include <cstring>
#include <initializer_list>

namespace {
int failures = 0;

void expect(const bool condition, const char* message) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        ++failures;
    }
}

void arithmetic() {
    constexpr int standard[]{4, 8, 11};
    constexpr int maximum[]{100, 100, 100, 100, 100, 100, 100, 100};
    constexpr int minimum[]{-100, -100, -100, -100, -100, -100, -100, -100};
    constexpr int too_large[]{101};
    constexpr int too_small[]{-101};
    expect(lab_sum(standard, 3) == 23, "standard sum");
    expect(lab_sum(maximum, 8) == 800, "upper bound");
    expect(lab_sum(minimum, 8) == -800, "lower bound");
    expect(lab_sum(standard, 0) == worksheet_invalid, "empty input");
    expect(lab_sum(standard, 9) == worksheet_invalid, "excess count");
    expect(lab_sum(nullptr, 1) == worksheet_invalid, "null input");
    expect(lab_sum(too_large, 1) == worksheet_invalid, "excess value");
    expect(lab_sum(too_small, 1) == worksheet_invalid, "insufficient value");
}

void tag() {
    expect(lab_valid_tag("LAB0") && lab_valid_tag("LAB9"), "digit boundaries");
    expect(lab_valid_tag("LAB7"), "ordinary tag");
    for (const char* text : {"", "L", "LA", "LAB", "LAB/", "LAB:", "LAB12", "lab7", "ALB7"}) {
        expect(!lab_valid_tag(text), "invalid classroom label");
    }
    expect(!lab_valid_tag(nullptr), "null label");
}

void classification() {
    expect(std::strcmp(lab_grade(worksheet_invalid), "CLASSROOM INVALID") == 0, "sentinel");
    expect(std::strcmp(lab_grade(9), "CLASSROOM START") == 0, "lower boundary");
    expect(std::strcmp(lab_grade(10), "CLASSROOM PRACTICE") == 0, "practice begins");
    expect(std::strcmp(lab_grade(24), "CLASSROOM PRACTICE") == 0, "practice ends");
    expect(std::strcmp(lab_grade(25), "CLASSROOM READY") == 0, "ready begins");
}

void composition() {
    constexpr int vector[]{4, 8, 11};
    constexpr int invalid[]{101};
    expect(lab_evaluate(vector, 3, "LAB7") == 28, "worksheet adjustment");
    expect(lab_evaluate(vector, 3, "BAD7") == worksheet_invalid, "bad label propagation");
    expect(lab_evaluate(invalid, 1, "LAB7") == worksheet_invalid, "bad value propagation");
}
}

int main(int argc, char** argv) {
    if (argc != 2) {
        return 2;
    }
    if (std::strcmp(argv[1], "arithmetic") == 0) {
        arithmetic();
    } else if (std::strcmp(argv[1], "tag") == 0) {
        tag();
    } else if (std::strcmp(argv[1], "classification") == 0) {
        classification();
    } else if (std::strcmp(argv[1], "composition") == 0) {
        composition();
    } else {
        return 2;
    }
    return failures == 0 ? 0 : 1;
}
