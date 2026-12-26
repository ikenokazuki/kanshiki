/** Reads a web page or an SVG image without running it, and sorts what is in it into the places that the rules in rules/ look at. */
import { contentKind } from "./kind.ts";

/**
 * What can be found out without a list of words.
 * encoded-address: a script with a web address in a form that nobody can read. embedded-file: a program or an archive, or much data that is not a picture.
 * little-text: there is almost nothing to read. little-code: the scripts are short, apart from the data in them.
 */
export const FACTS = ["encoded-address", "embedded-file", "little-text", "little-code"] as const;
export type Fact = typeof FACTS[number];

/** All text here went through plain(). What was written with codes or put together from pieces is readable again, as far as that is simple. */
export interface Page {
  /** The text, the attributes like [name=value], and the scripts. */
  anywhere: string;
  /** About the whole page. */
  facts: Set<Fact>;
  /** Each script on its own, also those in attributes such as onclick and in javascript: addresses. */
  scripts: { script: string; facts: Set<Fact> }[];
}

/** Met if one of the words is found, or one of the facts is true. */
export type Condition = { script?: string[]; anywhere?: string[]; fact?: Fact[] };

const found = (words: string[] | undefined, text: string) => words !== undefined && words.some((word) => text.includes(word));
const isTrue = (facts: Fact[] | undefined, known: Set<Fact>) => facts !== undefined && facts.some((fact) => known.has(fact));

/** Whether all conditions are met. Those that need a script have to be met by one and the same script. */
export function matches(all: Condition[], page: Page): boolean {
  const open = all.filter((c) => !(isTrue(c.fact, page.facts) || found(c.anywhere, page.anywhere)));
  return !open.length || page.scripts.some(({ script, facts }) => open.every((c) => found(c.script, script) || isTrue(c.fact, facts)));
}

/** In lower case and without blanks, so that neither the layout nor a tag in the middle of a word matters. Quotation marks are all ", and a["b"] is a.b. */
export function plain(s: string): string {
  s = /[^\0-\x7f]/.test(s) ? s.normalize("NFKC").toLowerCase().replace(/[\s\p{Cc}\p{Default_Ignorable_Code_Point}]+/gu, "") : s.toLowerCase().replace(/[\0- \x7f]+/g, "");
  return s.replace(/['`]/g, '"').replace(/\["([a-z_$][\w$]*)"\]/g, ".$1");
}

/** The text of a page, in the encoding that a browser takes. */
export function decodePage(b: Uint8Array): string {
  const wide = b[0] === 0xff && b[1] === 0xfe || b[1] === 0 ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff || b[0] === 0 ? "utf-16be" : "";
  const said = /(?:charset|encoding)\s*=\s*["']?\s*([\w:-]+)/i.exec(String.fromCharCode(...b.subarray(0, 1024)))?.[1] ?? "";
  try {
    // A page in UTF-16 cannot say so in letters of one byte.
    return new TextDecoder(wide || (b[0] === 0xef && b[1] === 0xbb || /^utf-?16/i.test(said) ? "" : said) || "utf-8").decode(b);
  } catch { return new TextDecoder().decode(b); }
}

/** In characters, as they stand in the page. */
const LITTLE_TEXT = 300, LITTLE_CODE = 30_000, MUCH_DATA = 1_000;
/** A page can hold pages and packed code, which can hold more. Beyond MAX_UNPACKED, only the START of each piece is unpacked. */
const MAX_PAGES = 50, MAX_UNPACKED = 4 << 20, START = 60_000;

const letter = (code: number) => code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
const NAMED: Record<string, string> = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", plus: "+", colon: ":", sol: "/", bsol: "\\", period: ".", comma: ",", lpar: "(", rpar: ")", lsqb: "[", rsqb: "]", equals: "=", semi: ";", num: "#", lowbar: "_", grave: "`", newline: "\n", tab: "\t", excl: "!", percnt: "%", quest: "?" };
/** Undoes &amp; and &#38;. */
const references = (s: string) => s.includes("&") ? s.replace(/&(?:#x([\da-f]{1,8})|#(\d{1,8})|([a-z]{2,7}));?/gi, (all, hex, dec, name) => hex ? letter(parseInt(hex, 16)) : dec ? letter(Number(dec)) : NAMED[name.toLowerCase()] ?? all) : s;
/** Undoes \x26 and \u0026. */
const escapes = (s: string) => s.includes("\\") ? s.replace(/\\(?:x([\da-f]{2})|u([\da-f]{4})|u\{([\da-f]{1,6})\})/gi, (_, a, b, c) => letter(parseInt(a ?? b ?? c, 16))) : s;
/** Undoes %26, and calls `each` with what stood in signs like that. */
const percents = (s: string, each?: (s: string) => void) => s.includes("%") ? s.replace(/(?:%[\da-f]{2}){1,999}/gi, (all) => {
  let t: string;
  try { t = decodeURIComponent(all); } catch { t = all.replace(/%(..)/g, (_, hex) => letter(parseInt(hex, 16))); }
  each?.(t);
  return t;
}) : s;

/** What base64 stands for, with one character for each byte. */
function binary(s: string): string {
  s = s.replace(/=+$/, "").replaceAll("-", "+").replaceAll("_", "/");
  try { return atob(s.length % 4 === 1 ? s.slice(0, -1) : s); } catch { return ""; }
}
const fromBase64 = (s: string) => { const t = binary(s), b = new Uint8Array(t.length); for (let i = 0; i < b.length; i++) b[i] = t.charCodeAt(i); return b; };
const fromHex = (s: string) => { const b = new Uint8Array(s.length >> 1); for (let i = 0; i < b.length; i++) b[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16); return b; };
/** Null if there are other numbers among them. */
const fromCodes = (s: string) => { const all = s.split(",").map(Number); return all.every((n) => n <= 255) ? Uint8Array.from(all) : null; };

const UTF8 = new TextDecoder("utf-8", { fatal: true });
/** The text in these bytes, or null if they are something else. */
const textIn = (b: Uint8Array) => { try { const s = UTF8.decode(b); return /[\0-\x08\x0e-\x1f\x7f]/.test(s) ? null : s; } catch { return null; } };
/** Pictures, and what else pages hold for the same reasons: fonts, sound, films and WebAssembly. */
const isPicture = (b: Uint8Array) => /^(?:\x89PNG|\xff\xd8\xff|GIF8|RIFF|wOF[F2]|\0\x01\0\0|OTTO|\0\0[\x01\x02]\0|BM|ID3|OggS|\xff[\xe0-\xff]|\x1aE\xdf\xa3|....ftyp|\0asm|(?:<[?!][^>]*>|\s)*<svg)/is.test(String.fromCharCode(...b.subarray(0, 1000)));

// In a hostile page, everything can be millions of letters long. Browsers give up on regular expressions that repeat something so often, so none here does.
// To find where something ends, look for the first letter that does not belong to it.
const nextIn = (s: string, wanted: RegExp, from: number) => { wanted.lastIndex = from; return wanted.exec(s)?.index ?? s.length; };
const NO_BLANK = /\S/g, NO_GAP = /[^\s/]/g, NAME_END = /[\s/>=]/g, VALUE_END = /[\s>]/g, COMMENT_END = /--!?>/g, NO_BASE64 = /[^\w+/-]/g, NO_CODE = /[^\da-fx,\s]/gi;
/** Base64 is often written in lines, which are put together again. The line end comes first here because that is much faster to look for. */
const LINE_ENDS = /\\?\r?\n(?<=[\w+/-]{40}\\?\r?\n)[ \t]{0,99}(?=[\w+/-])/g;
/** The start of base64 or hexadecimal digits in quotation marks, or of a list of bytes. */
const PACKED = /["'`,](?=[\w+/-]{16})|\b(?:0x[\da-f]{1,2}|\d{1,3})(?:\s{0,9},\s{0,9}(?:0x[\da-f]{1,2}|\d{1,3})){7}/gi;
/** Elements of HTML whose content is not made of tags, and those of them whose content is shown. */
const RAW = new Set(["script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"]), SHOWN = new Set(["textarea", "title", "xmp"]);
/** Elements that open what they are given as a page. */
const FRAMES = new Set(["iframe", "frame", "embed", "object"]);

/** `xml`: SVG and XHTML have other rules than HTML. When in doubt, something counts as a script. */
export function readPage(source: string, xml = false): Page {
  const text: string[] = [], attributes: string[] = [], facts = new Set<Fact>(), scripts: Page["scripts"] = [];
  const pages = [{ source, xml }], code: string[] = [];
  /** `data`: found so far in the script or attribute at hand, because what belongs together may be cut in pieces, but stands in one place. */
  let shown = 0, length = 0, data = 0, room = MAX_UNPACKED;

  for (let i = 0; i < pages.length && i < MAX_PAGES; i++) {
    parse(pages[i]!.source.replace(LINE_ENDS, ""), pages[i]!.xml);
    for (const s of code.splice(0)) if (s.trim()) run(s);
  }
  if (shown < LITTLE_TEXT) facts.add("little-text");
  if (length < LITTLE_CODE) facts.add("little-code");
  return { anywhere: [plain(text.join("")), plain(attributes.join("")), ...scripts.map((s) => s.script)].join("\n"), facts, scripts };

  function parse(source: string, xml: boolean) {
    let at = 0, style = false;
    const after = (mark: string, from: number) => { const i = source.indexOf(mark, from); return i < 0 ? source.length : i + mark.length; };
    while (at < source.length) {
      let tag = source.indexOf("<", at);
      if (tag < 0) tag = source.length;
      if (tag > at && !style) say(references(source.slice(at, tag)));
      const first = source.charCodeAt(tag + 1) | 32;
      if (!(first >= 97 && first <= 122)) { // not the start of an element
        const next = source[tag + 1];
        if (source.startsWith("<!--", tag)) at = after(">", nextIn(source, COMMENT_END, tag + 2));
        else if (source.startsWith("<![CDATA[", tag)) { at = after("]]>", tag); if (!style) say(source.slice(tag + 9, at - 3)); }
        else if (next === "/" || next === "!" || next === "?") { at = after(">", tag); style &&= !/^<\/(?:[^\s:>]+:)?style/i.test(source.slice(tag, tag + 30)); }
        else at = tag + 1;
        continue;
      }
      let end = nextIn(source, NAME_END, tag + 1), name = source.slice(tag + 1, end).toLowerCase();
      if (xml) name = name.slice(name.indexOf(":") + 1);
      for (let from = nextIn(source, NO_GAP, end); from < source.length && source[from] !== ">"; from = nextIn(source, NO_GAP, end)) {
        end = nextIn(source, NAME_END, from + 1);
        const key = source.slice(from, end).toLowerCase(), equals = nextIn(source, NO_BLANK, end);
        let value = "";
        if (source[equals] === "=") {
          const start = nextIn(source, NO_BLANK, equals + 1), quote = source[start] === '"' || source[start] === "'";
          end = quote ? after(source[start]!, start + 1) : nextIn(source, VALUE_END, start);
          value = quote ? source.slice(start + 1, end - 1) : source.slice(start, end);
        }
        attribute(name, key.slice(key.indexOf(":") + 1), references(value));
      }
      at = after(">", end);
      if (xml ? name !== "script" || source[at - 2] === "/" : !RAW.has(name)) { style ||= name === "style" && source[at - 2] !== "/"; continue; }
      const close = new RegExp(`</${xml ? "(?:[^\\s:>]+:)?" : ""}${name}(?=[\\s/>])`, "gi");
      let stop = source.length;
      for (let from = at; ;) {
        close.lastIndex = from;
        stop = close.exec(source)?.index ?? source.length;
        const block = xml ? source.indexOf("<![CDATA[", from) : -1; // in which the closing tag means nothing
        if (block < 0 || block > stop) break;
        from = after("]]>", block);
      }
      const inside = source.slice(at, stop);
      at = stop;
      if (name === "script") code.push(references(inside.replace(/<!\[CDATA\[|\]\]>/g, ""))); // also in HTML, where an image can stand among the tags
      else if (SHOWN.has(name)) say(references(inside));
    }
  }

  function say(s: string) {
    text.push(s);
    if (shown < LITTLE_TEXT) shown += plain(s).length;
    unpackAll(s);
  }

  function attribute(element: string, key: string, value: string) {
    const start = value.slice(0, 200).replace(/[\0- ]+/g, "").toLowerCase();
    if (key.startsWith("on") || start.startsWith("javascript:")) { code.push(value); return; }
    if (key === "srcdoc") { pages.push({ source: value, xml: false }); return; }
    if (start.startsWith("data:")) {
      data = 0;
      const comma = value.indexOf(",") + 1, type = value.slice(0, comma), body = percents(value.slice(comma));
      const inside = /;\s*base64\s*,$/i.test(type) ? unpack(body.replace(/\s+/g, "")) : body;
      if (inside !== null && FRAMES.has(element) && /html|xml/i.test(type)) pages.push({ source: inside, xml: false });
      else if (inside !== null && /javascript|ecmascript/i.test(type)) code.push(inside);
      value = type;
    } else unpackAll(value);
    attributes.push(`[${key}=${value}]`);
  }

  /** If there is nothing else in it. */
  function unpackAll(s: string) {
    s = s.trim();
    data = 0;
    if (s.length >= 16 && nextIn(s, NO_BASE64, 0) >= s.length - 2) unpack(s);
  }

  /** Notes what this data is. Returns the text in it, if it is text and was read to its end. */
  function unpack(s: string, read: (s: string) => Uint8Array | null = fromBase64): string | null {
    // Most short pieces are only names, so their first letters are tried before all else.
    if (read === fromBase64 && s.length < 64 && !/^[\t\n\r -~]*$/.test(binary(s.slice(0, 8)))) return null;
    const whole = (room -= s.length) >= 0, b = read(whole ? s : s.slice(0, START));
    if (!b) return null;
    if (contentKind(b, 1e9) !== "other" || !isPicture(b) && (data += s.length) >= MUCH_DATA) facts.add("embedded-file");
    return whole ? textIn(b) : null;
  }

  function run(s: string) {
    const own = new Set<Fact>(), more: string[] = [];
    const reveal = (t: string | null) => {
      if (t === null) return "";
      if (/^\s*(?:https?:)?\/\/[\w-]/i.test(t)) own.add("encoded-address");
      if (!/<(?:script|body|html|svg|iframe)\b/i.test(t)) return t;
      pages.push({ source: t, xml: false });
      return "";
    };
    s = escapes(s).replace(/["'`]\s{0,99}\+\s{0,99}["'`]/g, "");
    length += s.length;
    data = 0;
    PACKED.lastIndex = 0;
    for (let m = PACKED.exec(s); m; m = PACKED.exec(s)) {
      const quoted = m[0].length === 1, from = m.index + Number(quoted), end = nextIn(s, quoted ? NO_BASE64 : NO_CODE, from), piece = s.slice(from, end);
      PACKED.lastIndex = end;
      if (quoted && !/^={0,2}["'`]/.test(s.slice(end, end + 3))) continue;
      if (piece.length >= 64) length -= piece.length;
      more.push(reveal(unpack(piece, !quoted ? fromCodes : /[^\da-f]/i.test(piece) ? fromBase64 : fromHex)));
    }
    s = percents(s, reveal);
    scripts.push({ script: plain([s, ...more].join("\n")), facts: own });
  }
}
