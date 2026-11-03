#include "parse_int.h"

#include <limits.h>

/* long, not int: the running value has to exceed INT_MAX before it can be
 * compared against it. On a platform where long is 32 bits this would
 * itself overflow, which is why the check is per digit rather than at the
 * end. */
static int accumulate(const char *s, size_t len, size_t *consumed) {
    long value = 0;
    size_t i = 0;
    for (; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') break;
        value = value * 10 + (s[i] - '0');
        if (value > INT_MAX) return -1;
    }
    *consumed = i;
    return (int)value;
}

int parse_whole_number(const char *s, size_t len) {
    size_t consumed = 0;
    int value = accumulate(s, len, &consumed);
    if (value < 0 || consumed != len || len == 0) return -1;
    return value;
}

int parse_leading_number(const char *s, size_t len) {
    size_t consumed = 0;
    int value = accumulate(s, len, &consumed);
    if (value < 0 || consumed == 0) return -1;
    return value;
}
