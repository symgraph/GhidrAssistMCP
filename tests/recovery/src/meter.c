#include <stdint.h>
#include <stdio.h>
#define NOINLINE __attribute__((noinline))

typedef struct {
    uint32_t units;
    uint16_t rate;
    uint8_t active;
    uint8_t zone;
    const char *label;
} Meter;

NOINLINE int quote_meter(const Meter *m, int credit) {
    if (!m->active) return -1;
    int gross = m->units * m->rate + m->zone;
    printf("meter.c %s gross=%d\n", m->label, gross);
    return gross > credit ? gross - credit : 0;
}

#ifdef MODERATE
typedef int (*Adjustment)(int);
typedef struct {
    Meter meters[3];
    Adjustment discounts[2];
    unsigned count;
} Ledger;

static int standard(int v) { return v - v / 10; }
static int weekend(int v) { return v / 2; }

NOINLINE int total_ledger(const Ledger *book, int credit) {
    int sum = 0;
    for (unsigned i = 0; i < book->count; i++) {
        const Meter *m = &book->meters[i];
        int price = quote_meter(m, credit);
        if (price > 0) sum += book->discounts[m->zone & 1](price);
    }
    return sum;
}
#endif

int main(int argc, char **argv) {
    (void)argv;
    Meter first = {12, 5, 1, 2, "north"};
#ifdef MODERATE
    Ledger book = {{first, {7, 4, 1, 1, "west"}, {6, 2, 0, 4, "idle"}},
                   {standard, weekend}, 3};
    int value = total_ledger(&book, argc);
#else
    int value = quote_meter(&first, argc);
#endif
    printf("invoice=%d\n", value);
}
