#ifndef MINITEST_H
#define MINITEST_H

#include <stdio.h>
#include <string.h>

extern int mt_checks;
extern int mt_failures;

#define CHECK(cond)                                                                            \
    do {                                                                                       \
        mt_checks++;                                                                           \
        if (!(cond)) {                                                                         \
            mt_failures++;                                                                     \
            fprintf(stderr, "    FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                \
        }                                                                                      \
    } while (0)

#define CHECK_EQ_I(a, b)                                                                       \
    do {                                                                                       \
        long long mt_a = (long long)(a);                                                       \
        long long mt_b = (long long)(b);                                                       \
        mt_checks++;                                                                           \
        if (mt_a != mt_b) {                                                                    \
            mt_failures++;                                                                     \
            fprintf(stderr, "    FAIL %s:%d: %s == %s (%lld vs %lld)\n", __FILE__, __LINE__,   \
                    #a, #b, mt_a, mt_b);                                                       \
        }                                                                                      \
    } while (0)

#define CHECK_EQ_U(a, b)                                                                       \
    do {                                                                                       \
        unsigned long long mt_a = (unsigned long long)(a);                                     \
        unsigned long long mt_b = (unsigned long long)(b);                                     \
        mt_checks++;                                                                           \
        if (mt_a != mt_b) {                                                                    \
            mt_failures++;                                                                     \
            fprintf(stderr, "    FAIL %s:%d: %s == %s (%llu vs %llu)\n", __FILE__, __LINE__,   \
                    #a, #b, mt_a, mt_b);                                                       \
        }                                                                                      \
    } while (0)

#define CHECK_STR(a, b)                                                                        \
    do {                                                                                       \
        mt_checks++;                                                                           \
        if (strcmp((a), (b)) != 0) {                                                           \
            mt_failures++;                                                                     \
            fprintf(stderr, "    FAIL %s:%d: \"%s\" vs \"%s\"\n", __FILE__, __LINE__, (a), (b)); \
        }                                                                                      \
    } while (0)

#define CHECK_MEM(a, b, n) CHECK(memcmp((a), (b), (n)) == 0)

#define TEST(name) static void name(void)
#define RUN(name)                                                                              \
    do {                                                                                       \
        int mt_before = mt_failures;                                                           \
        name();                                                                                \
        printf("  %-44s %s\n", #name, mt_failures == mt_before ? "ok" : "FAIL");               \
    } while (0)

#endif
