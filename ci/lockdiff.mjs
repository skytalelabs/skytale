// A JSON lockfile in a diff, narrowed to what the change touched.
//
// A hunk of JSON is not JSON, so diff mode cannot read a lockfile's added
// lines and answers "format needs the whole file". The action then audited
// the whole lockfile: every pin of the resolved tree, minutes of hops and a
// large share of the daily quota, for a one-line bump. Both versions are in
// the checkout, so the entries whose text the change altered can be cut out
// of the new file and audited alone -- a pruned lockfile is a document of
// the same format, and the document's scalar members (lockfileVersion,
// bomFormat, spdxVersion, content-hash) are kept so it still identifies as
// one. When the two versions cannot be compared, the whole file is still
// audited, and the action says so rather than falling back in silence.
import { basename } from "node:path";

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const text = (v) => JSON.stringify(v);

/** Array members: an element the base holds identically is not a change.
 * A package array (composer.lock's `packages`, an SPDX `packages`, a
 * CycloneDX `components`) has no key the format guarantees, so the element
 * itself is its identity. */
function pruneArray(head, base) {
  const held = new Set((Array.isArray(base) ? base : []).map(text));
  const value = head.filter((e) => !held.has(text(e)));
  return { value, entries: value.length };
}

/** Object members: a scalar is a marker of the document itself and stays;
 * a container the base holds unchanged goes; one that differs is descended,
 * so a bumped package keeps its own fields and sheds its unchanged
 * neighbours. */
function pruneObject(head, base) {
  const value = {};
  let entries = 0;
  for (const [key, member] of Object.entries(head)) {
    if (!isObject(member) && !Array.isArray(member)) {
      value[key] = member;
      continue;
    }
    const held = isObject(base) ? base[key] : undefined;
    if (text(member) === text(held)) continue;
    const pruned = prune(member, held);
    value[key] = pruned.value;
    // A changed container with no changed container inside it is the entry.
    entries += pruned.entries || 1;
  }
  return { value, entries };
}

function prune(head, base) {
  return Array.isArray(head) ? pruneArray(head, base) : pruneObject(head, base);
}

/** The new document with every entry the base holds unchanged removed, and
 * the number of entries left; `why` instead when the two cannot be
 * compared. */
export function narrowLock(headText, baseText) {
  let head, base;
  try {
    head = JSON.parse(headText);
    base = JSON.parse(baseText);
  } catch {
    return { why: "both versions have to be JSON to be compared" };
  }
  if (!isObject(head) || !isObject(base)) return { why: "both versions have to be a JSON object" };
  const pruned = pruneObject(head, base);
  return { manifest: text(pruned.value), entries: pruned.entries };
}

const plural = (n) => (n === 1 ? "entry" : "entries");

/** The follow-up call for a file whose format diff mode cannot read from
 * added lines: narrowed to the entries the change touched when the base
 * copy is there to compare against, the whole file otherwise -- and either
 * way a line in the log saying which it was and why. */
export class LockFollowUp {
  constructor({ readHead, readBase, log }) {
    this.readHead = readHead;
    this.readBase = readBase;
    this.log = log;
  }

  /** The audit arguments for `path`, or null when the change altered no
   * entry of it and there is nothing left to audit. */
  call(path) {
    const head = this.readHead(path);
    const filename = basename(path);
    const base = this.readBase(path);
    if (!base) return this.whole(path, head, filename, "no base copy of it in the checkout");
    const narrowed = narrowLock(head, base);
    if (narrowed.why) return this.whole(path, head, filename, narrowed.why);
    if (!narrowed.entries) {
      this.log(`::notice::${path}: the change altered no dependency entry; not audited.`);
      return null;
    }
    this.log(`::notice::${path}: audited the ${narrowed.entries} ${plural(narrowed.entries)} ` +
      "the change touched, not the whole lockfile.");
    return { manifest: narrowed.manifest, filename };
  }

  whole(path, head, filename, why) {
    this.log(`::notice::${path}: diff mode cannot read this format from added lines alone and ` +
      `it could not be narrowed (${why}); auditing the whole file.`);
    return { manifest: head, filename };
  }
}
