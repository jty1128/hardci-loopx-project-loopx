/**
 * Structural recovery for a persisted JSONL line whose later members are
 * damaged.
 *
 * A receipt admission is the set of identity members a writer completed before
 * a display field such as `summary` was corrupted.  Recovering those members
 * from a decodable prefix keeps the committed identity readable without
 * treating arbitrary torn or diagnostic bytes as a valid record: every member
 * must parse completely as JSON, and the caller still decides which identities
 * it trusts.  Nothing here invents a value that the bytes do not contain.
 */

const WHITESPACE = new Set([" ", "\t", "\n", "\r"]);
const MAX_DEPTH = 64;
const NUMBER_AT = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/;

/** The longest prefix of `bytes` that is valid UTF-8, or null if none is. */
export function utf8DecodablePrefix(bytes: Uint8Array): string | null {
  let index = 0;
  const length = bytes.length;
  const continuation = (at: number, low = 0x80, high = 0xbf): boolean =>
    at < length && bytes[at] >= low && bytes[at] <= high;
  while (index < length) {
    const first = bytes[index];
    if (first < 0x80) {
      index += 1;
      continue;
    }
    if (first >= 0xc2 && first <= 0xdf) {
      if (!continuation(index + 1)) break;
      index += 2;
      continue;
    }
    if (first >= 0xe0 && first <= 0xef) {
      const low = first === 0xe0 ? 0xa0 : 0x80;
      const high = first === 0xed ? 0x9f : 0xbf;
      if (!continuation(index + 1, low, high) || !continuation(index + 2)) break;
      index += 3;
      continue;
    }
    if (first >= 0xf0 && first <= 0xf4) {
      const low = first === 0xf0 ? 0x90 : 0x80;
      const high = first === 0xf4 ? 0x8f : 0xbf;
      if (
        !continuation(index + 1, low, high) ||
        !continuation(index + 2) ||
        !continuation(index + 3)
      ) break;
      index += 4;
      continue;
    }
    break;
  }
  if (index === 0) return null;
  return new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes.subarray(0, index));
}

interface CompleteValue {
  readonly ok: true;
  readonly value: unknown;
  readonly next: number;
}

interface IncompleteValue {
  readonly ok: false;
}

type ParsedValue = CompleteValue | IncompleteValue;

function skipWhitespace(text: string, index: number): number {
  let next = index;
  while (next < text.length && WHITESPACE.has(text[next])) next += 1;
  return next;
}

function parseStringAt(text: string, index: number): CompleteValue | IncompleteValue {
  let next = index + 1;
  let value = "";
  while (next < text.length) {
    const character = text[next];
    if (character === '"') return { ok: true, value, next: next + 1 };
    if (character !== "\\") {
      if (character.charCodeAt(0) < 0x20) return { ok: false };
      value += character;
      next += 1;
      continue;
    }
    const escape = text[next + 1];
    if (escape === undefined) return { ok: false };
    const simple: Record<string, string> = {
      '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f",
      n: "\n", r: "\r", t: "\t",
    };
    if (Object.hasOwn(simple, escape)) {
      value += simple[escape];
      next += 2;
      continue;
    }
    if (escape !== "u") return { ok: false };
    const code = text.slice(next + 2, next + 6);
    if (!/^[0-9a-fA-F]{4}$/.test(code)) return { ok: false };
    value += String.fromCharCode(Number.parseInt(code, 16));
    next += 6;
  }
  return { ok: false };
}

function parseValueAt(
  text: string,
  index: number,
  depth: number,
): ParsedValue {
  if (depth > MAX_DEPTH) return { ok: false };
  const at = skipWhitespace(text, index);
  const character = text[at];
  if (character === undefined) return { ok: false };
  if (character === '"') return parseStringAt(text, at);
  if (character === "{") return parseObjectAt(text, at, depth + 1);
  if (character === "[") return parseArrayAt(text, at, depth + 1);
  if (text.startsWith("true", at)) return { ok: true, value: true, next: at + 4 };
  if (text.startsWith("false", at)) return { ok: true, value: false, next: at + 5 };
  if (text.startsWith("null", at)) return { ok: true, value: null, next: at + 4 };
  const number = NUMBER_AT.exec(text.slice(at));
  if (number === null) return { ok: false };
  return { ok: true, value: Number(number[0]), next: at + number[0].length };
}

function parseArrayAt(text: string, index: number, depth: number): ParsedValue {
  const items: unknown[] = [];
  let next = skipWhitespace(text, index + 1);
  if (text[next] === "]") return { ok: true, value: items, next: next + 1 };
  while (next < text.length) {
    const item = parseValueAt(text, next, depth);
    if (!item.ok) return item;
    items.push(item.value);
    next = skipWhitespace(text, item.next);
    if (text[next] === ",") {
      next = skipWhitespace(text, next + 1);
      continue;
    }
    if (text[next] === "]") return { ok: true, value: items, next: next + 1 };
    return { ok: false };
  }
  return { ok: false };
}

function parseObjectAt(text: string, index: number, depth: number): ParsedValue {
  const pairs: [string, unknown][] = [];
  let next = skipWhitespace(text, index + 1);
  if (text[next] === "}") {
    return { ok: true, value: Object.fromEntries(pairs), next: next + 1 };
  }
  while (next < text.length) {
    if (text[next] !== '"') return { ok: false };
    const key = parseStringAt(text, next);
    if (!key.ok) return key;
    next = skipWhitespace(text, key.next);
    if (text[next] !== ":") return { ok: false };
    next = skipWhitespace(text, next + 1);
    const value = parseValueAt(text, next, depth);
    if (!value.ok) return value;
    pairs.push([key.value as string, value.value]);
    next = skipWhitespace(text, value.next);
    if (text[next] === ",") {
      next = skipWhitespace(text, next + 1);
      continue;
    }
    if (text[next] === "}") {
      return { ok: true, value: Object.fromEntries(pairs), next: next + 1 };
    }
    return { ok: false };
  }
  return { ok: false };
}

/**
 * Top-level members of a JSON object that parse completely before the first
 * damaged or unterminated member.  A member that fails to parse is dropped, so
 * a damaged `summary` cannot erase the identity members that precede it, and a
 * torn value cannot add a member the writer never finished.
 */
export function jsonObjectPrefixMembers(
  text: string,
): readonly (readonly [string, unknown])[] {
  const members: [string, unknown][] = [];
  let next = skipWhitespace(text, 0);
  if (text[next] !== "{") return [];
  next = skipWhitespace(text, next + 1);
  if (text[next] === "}") return [];
  while (next < text.length) {
    if (text[next] !== '"') return members;
    const key = parseStringAt(text, next);
    if (!key.ok) return members;
    next = skipWhitespace(text, key.next);
    if (text[next] !== ":") return members;
    next = skipWhitespace(text, next + 1);
    const value = parseValueAt(text, next, 1);
    if (!value.ok) return members;
    members.push([key.value as string, value.value]);
    next = skipWhitespace(text, value.next);
    if (text[next] !== ",") return members;
    next = skipWhitespace(text, next + 1);
  }
  return members;
}
