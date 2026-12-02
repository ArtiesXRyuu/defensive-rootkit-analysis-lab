#include <array>
#include <numeric>

int main() {
    const std::array<int, 4> values{1, 2, 3, 4};
    return std::accumulate(values.begin(), values.end(), 0) == 10 ? 0 : 1;
}
