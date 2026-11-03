/* Reading an integer out of text, with somewhere to report failure.
 *
 * atoi has no error channel: it answers 0 for "banana" and 12 for
 * "12abc", and it cannot be given a length, so it reads past the end of
 * a buffer that is not NUL-terminated.
 *
 * Two readings, because callers want different things and conflating
 * them introduces bugs. A command-line value must be a
 * number and nothing else; a number embedded in a JSON body is followed
 * by a comma or a brace and the caller only knows where it starts.
 */
#ifndef SKYTALE_PARSE_INT_H
#define SKYTALE_PARSE_INT_H

#include <stddef.h>

/* The whole span, or -1. Empty input, any non-digit anywhere in it, and
 * a value past INT_MAX are all -1; there is no partial answer. */
int parse_whole_number(const char *s, size_t len);

/* The leading run of digits within the span, or -1 when it does not
 * start with one. Stops at the first non-digit or at len, whichever
 * comes first, so it never reads past what the caller vouched for. A
 * value past INT_MAX is -1. */
int parse_leading_number(const char *s, size_t len);

#endif
