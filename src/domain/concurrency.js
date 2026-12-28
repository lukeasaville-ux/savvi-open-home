// @ts-check
// Saving without silently losing work. Every record carries a version that goes up on each change. A save names
// the version it was based on; if the record has moved on since, the save is refused and nothing is overwritten.
// Clearing a filled field must be asked for by name. Nothing in the live app uses this yet.

/**
 * @param {{ version: number, [k: string]: any }} record  the record as stored now
 * @param {Record<string, any>} patch                      the fields the caller wants to change
 * @param {{ baseVersion: number, by: string, at: string, clear?: string[] }} meta
 */
export function applyUpdate(record, patch, meta) {
  if (!meta || !meta.by || !meta.at) return { ok: false, error: "who_and_when_required" };
  if (!Number.isInteger(meta.baseVersion)) return { ok: false, error: "base_version_required" };
  if (meta.baseVersion !== record.version) return { ok: false, error: "stale", currentVersion: record.version };
  const clear = new Set(meta.clear || []);
  /** @type {Record<string, { before: any, after: any }>} */ const changed = {};
  /** @type {string[]} */ const refused = [];
  for (const [k, v] of Object.entries(patch || {})) {
    if (k === "version" || k === "id") continue;
    const before = record[k];
    const empty = v === "" || v === null || v === undefined || (Array.isArray(v) && v.length === 0);
    const had = !(before === "" || before === null || before === undefined || (Array.isArray(before) && before.length === 0));
    if (empty && had && !clear.has(k)) { refused.push(k); continue; }
    if (JSON.stringify(before) !== JSON.stringify(v)) changed[k] = { before, after: v };
  }
  if (refused.length) return { ok: false, error: "would_erase", fields: refused };
  if (!Object.keys(changed).length) return { ok: true, record, audit: null };
  /** @type {{ version: number, [k: string]: any }} */ const next = { ...record, version: record.version + 1 };
  for (const k of Object.keys(changed)) next[k] = changed[k].after;
  return { ok: true, record: next, audit: { recordId: record.id, by: meta.by, at: meta.at, fromVersion: record.version, toVersion: next.version, changed } };
}

/** Notes are only ever added, each as its own entry with a unique id, so two people adding at once both keep theirs.
 * @param {{ id: string, [k: string]: any }[]} notes @param {{ id: string, text: string, by: string, at: string }} note */
export function addNote(notes, note) {
  if (!note || !note.id || !note.text || !note.by || !note.at) throw new Error("a note needs an id, text, an author and a time");
  return (notes || []).some(n => n.id === note.id) ? notes : [...(notes || []), note];
}
