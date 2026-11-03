/* A sentence the HOST adds to a reply the planner wrote.
 *
 * The scanner's audit and scan tools are answered by the sandboxed
 * planner, which knows nothing about the network and so nothing about
 * the published snapshot ledger. The one fact the host has to add to
 * those answers -- that the snapshot they were produced under has no
 * verified public record -- is therefore added here, to the reply as it
 * passes back through the host.
 *
 * The note is spliced into the existing text, not emitted as a second
 * content item or a re-built envelope: a reply carrying anything beside
 * its text (structuredContent) keeps it, and a reply of any other shape
 * (an error) is left exactly as the planner wrote it.
 *
 * Only a first-party fact about this client belongs in a note, for the
 * reason search_hints.h gives: the same channel carries third-party
 * text, and an instruction in it is indistinguishable from one a
 * poisoned result injected.
 */
#ifndef SKYTALE_MCP_TEXT_NOTE_H
#define SKYTALE_MCP_TEXT_NOTE_H

#include <stddef.h>

#include "strbuf.h"

/* Append `escaped_note` -- already JSON-escaped, since it is spliced
 * inside a JSON string -- to the text content of the response occupying
 * out[from .. out->len). 1 when it was appended, 0 when the region is
 * not a text result and was left unchanged. */
int mcp_text_note_append(Strbuf *out, size_t from, const char *escaped_note);

#endif /* SKYTALE_MCP_TEXT_NOTE_H */
