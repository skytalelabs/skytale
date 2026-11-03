/* Whether the query traces exist in this binary at all.
 *
 * SKYTALE_DEBUG_SEARCH and SKYTALE_TRACE_STATES print the plaintext query
 * and the path it took to stderr, and an MCP host keeps its client's
 * stderr in a log file, so a shipped binary must not carry the traces one
 * environment variable away from being on. A release build is compiled
 * with SKYTALE_RELEASE_BUILD defined and both switches then read as off
 * whatever the environment says; every other build -- a developer's, a
 * sanitizer build, the unit test targets -- keeps the traces, so a query
 * can still be traced against a non-release client.
 *
 * This header ships in the release and is exported publicly, so it names
 * no internal path.
 */
#ifndef SKYTALE_TRACE_BUILD_H
#define SKYTALE_TRACE_BUILD_H

#ifdef SKYTALE_RELEASE_BUILD
#define SKYTALE_TRACES_ENABLED 0
#else
#define SKYTALE_TRACES_ENABLED 1
#endif

#endif /* SKYTALE_TRACE_BUILD_H */
