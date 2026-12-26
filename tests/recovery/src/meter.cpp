#include <cstdio>
#define NOINLINE __attribute__((noinline))
namespace billing {
struct Tariff {
    virtual int charge(int units) const = 0;
    virtual const char *label() const = 0;
    virtual ~Tariff() = default;
};
struct Linear final : Tariff {
    int rate;
    explicit Linear(int n) : rate(n) {}
    NOINLINE int charge(int units) const override { return units * rate; }
    const char *label() const override { return "linear"; }
};
NOINLINE int quote_tariff(const Tariff &plan, int units) {
    int price = plan.charge(units);
    std::printf("meter.cpp %s gross=%d\n", plan.label(), price);
    return price;
}
#ifdef MODERATE
struct Tiered final : Tariff {
    int limit, low, high;
    Tiered(int n, int a, int b) : limit(n), low(a), high(b) {}
    NOINLINE int charge(int n) const override {
        return n <= limit ? n * low : limit * low + (n - limit) * high;
    }
    const char *label() const override { return "tiered"; }
};
struct Invoice {
    const Tariff *plans[2];
    int usage[3];
    NOINLINE int total() const {
        int sum = 0;
        for (int n : usage) sum += quote_tariff(*plans[n & 1], n);
        return sum;
    }
};
#endif
}
int main(int argc, char **) {
    using namespace billing;
    Linear first(5);
#ifdef MODERATE
    Tiered second(8, 2, 4);
    Invoice book{{&first, &second}, {12, argc + 8, 7}};
    int total = book.total();
#else
    int total = quote_tariff(first, argc + 11);
#endif
    std::printf("invoice=%d\n", total);
}
