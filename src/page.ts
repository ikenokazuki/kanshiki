/** Reads a web page or an SVG image without running it, and sorts what is in it into the places that the rules in rules/ look at. */
import { contentKind } from "./kind.ts";

/** The endings of what a browser opens as a page. True: by the rules of XML. */
export const PAGES = new Map([["html", false], ["htm", false], ["shtml", false], ["shtm", false], ["ehtml", false], ["xhtml", true], ["xhtm", true], ["xht", true], ["svg", true]]);

/**
 * What can be found out without a list of words.
 * encoded-address: a script with a web address in a form that nobody can read, or in pieces. embedded-file: a program or an archive, a script with text in a form that nobody can read, or much data that is not a picture.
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
  /** False if it holds more than the limits below allow to read. */
  whole: boolean;
}

/** Met if one of the words is found, or one of the facts is true. */
export type Condition = { script?: string[]; anywhere?: string[]; fact?: Fact[] };

const found = (words: string[] | undefined, text: string) => words !== undefined && words.some((word) => text.includes(word));
const isTrue = (facts: Fact[] | undefined, known: Set<Fact>) => facts !== undefined && facts.some((fact) => known.has(fact));

/** Whether all conditions are met. Those that need a script have to be met by one and the same script. */
export function matches(all: Condition[], page: Page): boolean {
  const met = (c: Condition) => isTrue(c.fact, page.facts) || found(c.anywhere, page.anywhere);
  // Most pages lack one of them altogether, which is quicker to see than what each of a hundred thousand scripts does.
  if (!all.every((c) => found(c.script, page.anywhere) || met(c) || page.scripts.some(({ facts }) => isTrue(c.fact, facts)))) return false;
  const open = all.filter((c) => !met(c));
  return !open.length || page.scripts.some(({ script, facts }) => open.every((c) => found(c.script, script) || isTrue(c.fact, facts)));
}

/** In pieces, because a row of a million accents would take minutes, and without two characters that become a whole sentence, because a million of them would take gigabytes. */
const normalize = (s: string) => s.replace(/[\ufdfa\ufdfb]/g, "").replace(/[^]{1,1000}/g, (piece) => piece.normalize("NFKC"));

/**
 * In lower case and without blanks, so that neither the layout nor a tag in the middle of a word matters.
 * Quotation marks are all ", a["b"] is a.b, and comparisons are \u2260, so that "x =" finds only where x is set.
 */
export function plain(s: string): string {
  s = /[^\0-\x7f]/.test(s) ? normalize(s).toLowerCase().replace(/[\s\p{Cc}\p{Default_Ignorable_Code_Point}]{1,999}/gu, "") : s.toLowerCase().replace(/[\0- \x7f]{1,999}/g, "");
  return s.replace(/['`]/g, '"').replace(/[=!]==?/g, "\u2260").replace(/\["([a-z_$][\w$]*)"\]/g, ".$1");
}

/** The text of a page, in the encoding that a browser takes. Without a mark in front, it sees UTF-16 only if the page begins with <? in it. */
export function decodePage(b: Uint8Array): string {
  const starts = (...bytes: number[]) => bytes.every((byte, i) => b[i] === byte);
  const wide = starts(0xff, 0xfe) || starts(0x3c, 0, 0x3f) ? "utf-16le" : starts(0xfe, 0xff) || starts(0, 0x3c, 0, 0x3f) ? "utf-16be" : "";
  const said = /<(?:meta|\?xml)\s[^>]*?(?:charset|encoding)\s*=\s*["']?\s*([\w:-]+)/i.exec(new TextDecoder("latin1").decode(b.subarray(0, 8192)))?.[1];
  let decoder = new TextDecoder(wide || "utf-8");
  if (!wide && said && !starts(0xef, 0xbb)) try {
    const other = new TextDecoder(said);
    if (!other.encoding.startsWith("utf-16")) decoder = other; // which cannot be said in letters of one byte
  } catch { /* no browser knows it either */ }
  return decoder.decode(b);
}

/** The first two in characters, without the blanks in the text. The last in bytes. */
const LITTLE_TEXT = 600, LITTLE_CODE = 30_000, MUCH_DATA = 1_000;
/** A page can hold pages and packed code, which can hold more. Beyond MAX_UNPACKED, only the START of each piece is unpacked. */
const MAX_PAGES = 50, MAX_READ = 30 << 20, MAX_UNPACKED = 4 << 20, START = 60_000;

const letter = (code: number) => code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
const ACCENTS = new Map([["grave", "\u0300"], ["acute", "\u0301"], ["circ", "\u0302"], ["tilde", "\u0303"], ["uml", "\u0308"], ["ring", "\u030a"], ["cedil", "\u0327"]]);
const BLANKS = "nbsp ensp emsp thinsp hairsp numsp puncsp shy zwj zwnj nobreak zerowidthspace";
const NAMED = new Map(Object.entries({ ...Object.fromEntries(BLANKS.split(" ").map((name) => [name, " "])), amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", plus: "+", colon: ":", sol: "/", bsol: "\\", period: ".", comma: ",", lpar: "(", rpar: ")", lsqb: "[", rsqb: "]", equals: "=", semi: ";", num: "#", lowbar: "_", grave: "`", newline: "\n", tab: "\t", excl: "!", percnt: "%", quest: "?" }));
const named = (name: string) => NAMED.get(name) ?? (ACCENTS.has(name.slice(1)) ? name[0]! + ACCENTS.get(name.slice(1)) : undefined);
/** Undoes &amp; and &#38;. */
const references = (s: string) => s.includes("&") ? s.replace(/&(?:#x([\da-f]{1,8})|#(\d{1,8})|([a-z]{2,14}));?/gi, (all, hex, dec, name) => hex ? letter(parseInt(hex, 16)) : dec ? letter(Number(dec)) : named(name.toLowerCase()) ?? all) : s;
/** Undoes \x26 and \u0026. */
const escapes = (s: string) => s.includes("\\") ? s.replace(/\\(?:x([\da-f]{2})|u([\da-f]{4})|u\{([\da-f]{1,6})\})/gi, (_, a, b, c) => letter(parseInt(a ?? b ?? c, 16))) : s;
/** Undoes %26 and %u0026, and calls `each` with what stood in signs like the first. They are read in rows, which must not end in the middle of a letter. */
const percents = (s: string, each?: (s: string) => void) => s.includes("%") ? s.replace(/%u([\da-f]{4})/gi, (_, hex) => letter(parseInt(hex, 16))).replace(/(?:%[c-f][\da-f](?:%[89ab][\da-f]){1,3}|%[\da-f]{2}){1,333}/gi, (all) => {
  const t = UTF8.decode(fromHex(all.replaceAll("%", "")));
  each?.(t);
  return t;
}) : s;

/** What base64 stands for, up to the first sign that does not belong to it. With one character for each byte. */
function binary(s: string): string {
  const end = nextIn(s, NO_BASE64, 0);
  return atob(s.slice(0, end % 4 === 1 ? end - 1 : end).replaceAll("-", "+").replaceAll("_", "/"));
}
const fromBase64 = (s: string) => { const t = binary(s), b = new Uint8Array(t.length); for (let i = 0; i < b.length; i++) b[i] = t.charCodeAt(i); return b; };
const fromHex = (s: string) => { const b = new Uint8Array(s.length >> 1); for (let i = 0; i < b.length; i++) b[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16); return b; };
/** Null if there are other numbers among them. */
const fromCodes = (s: string) => { const all = s.replace(/,\s{0,99}$/, "").split(",").map(Number); return all.every((n) => n <= 255) ? Uint8Array.from(all) : null; };

/** Errors take much longer than all else, so nothing here is tried that can fail. */
const UTF8 = new TextDecoder();
/** The text in these bytes, or null if they are something else. */
const textIn = (b: Uint8Array) => { const s = UTF8.decode(b); return /[\0-\x08\x0e-\x1f\x7f\ufffd]/.test(s) ? null : s; };
/** Pictures, and what else pages hold for the same reasons: fonts, sound, films and WebAssembly. */
const isPicture = (start: string) => /^(?:\x89PNG|\xff\xd8\xff|GIF8|RIFF|wOF[F2]|\0\x01\0\0|OTTO|\0\0[\x01\x02]\0|BM|ID3|OggS|\xff[\xe0-\xff]|\x1aE\xdf\xa3|....ftyp|\0asm|(?:<[?!][^>]*>|\s)*<svg)/is.test(start);

// In a hostile page, everything can be millions of letters long. Some browsers give up on a regular expression that repeats a choice or a class of Unicode so often,
// and any gets slow if it reads the same letters again and again. So every repetition of that kind has a limit, and to find where something ends, look for the first letter that does not belong to it.
const nextMatch = (s: string, wanted: RegExp, from: number) => { wanted.lastIndex = from; return wanted.exec(s)?.index ?? s.length; };
/** The same for one letter, which is asked for so often that the time counts. */
const nextIn = (s: string, wanted: RegExp, from: number) => { wanted.lastIndex = from; return wanted.test(s) ? wanted.lastIndex - 1 : s.length; };
const NO_BLANK = /\S/g, NO_GAP = /[^\s/]/g, NAME_END = /[\s/>=]/g, VALUE_END = /[\s>]/g, COMMENT_END = /--!?>/g, NO_BASE64 = /[^\w+/-]/g, NO_CODE = /[^\da-fx,\s]/gi;
/** Base64 is often written in lines, which are put together again. The line end comes first here because that is much faster to look for. */
const LINE_ENDS = /\\?\r?\n(?<=[\w+/-]{40}\\?\r?\n)[ \t]{0,99}(?=[\w+/-])/g;
/** What stands before a table or a note, which is ordinary to save. */
const NOTE = /data:(?:text\/(?!html)|application\/json)[\w;=/.+-]{0,60},$/i;
/** Two pieces of text with a + between them, and with a comma. */
const PLUS = /["'`]\s{0,99}\+\s{0,99}["'`]/g, COMMA = /["'`]\s{0,99},\s{0,99}["'`]/g;
/** An address that can be read up to its first dot, which may begin the next piece: "https://cdn" + ".example.com". Those without a dot are in the network of a company, or the script finds out the rest. */
const ADDRESS = /["'`]\s{0,9}(?:https?:)?\/\/[\w-]{1,63}(?:\.|["'`]\s{0,99}[+,]\s{0,99}["'`]\.)/gi;
const addresses = (s: string) => s.includes("//") ? s.match(ADDRESS)?.length ?? 0 : 0;
/** Many programs write signs as codes, which hides nothing as long as the letters and digits can be read: https\x3A\x2F\x2Fexample.com */
const signs = (s: string) => !s.includes("\\") ? s : s.replace(/\\(?:x|u00)([2-7][\da-f])/gi, (all, hex) => { const sign = letter(parseInt(hex, 16)); return /[a-z\d]/i.test(sign) ? all : sign; });
/** The start of base64 or hexadecimal digits in quotation marks, there also one of several between | signs, or of a list of bytes. */
const PACKED = /["'`,|](?=[\w+/-]{16})|\b(?:0x[\da-f]{1,2}|\d{1,3})(?:\s{0,9},\s{0,9}(?:0x[\da-f]{1,2}|\d{1,3})){7}/gi;
/** Elements of HTML whose content is not made of tags, and those of them whose content is shown. */
const RAW = new Set(["script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript"]), SHOWN = new Set(["textarea", "title", "xmp"]);
/** What matters for the end of a script: see scriptEnd(). */
const IN_IMAGE = /<!(?:--|\[CDATA\[)|<\/(?:[^\s:></]{1,99}:)?script(?=[\s/>])/gi, IN_HTML = /<!--|-->|<\/?script(?=[\s/>])/gi;
/** Elements that open what they are given as a page. */
const FRAMES = new Set(["iframe", "frame", "embed", "object"]);

/** Where the text after the next `mark` begins. */
const after = (s: string, mark: string, from: number) => { const i = s.indexOf(mark, from); return i < 0 ? s.length : i + mark.length; };

/** Where the script that begins at `from` ends. Not every closing tag ends it. */
function scriptEnd(s: string, from: number, image: boolean): number {
  if (image) for (let i = from; ;) {
    i = nextMatch(s, IN_IMAGE, i);
    if (s[i + 1] !== "!") return i;
    i = s[i + 2] === "-" ? after(s, "-->", i + 4) : after(s, "]]>", i);
  }
  let depth = 0; // 1: behind <!--, 2: also behind another <script>, to which the next closing tag belongs
  for (let i = nextMatch(s, IN_HTML, from); ; i = nextMatch(s, IN_HTML, i + 2)) {
    const next = s[i + 1];
    if (next === undefined || next === "/" && depth < 2) return i;
    depth = next === "-" ? 0 : next === "/" ? 1 : next === "!" ? Math.max(depth, 1) : depth && 2;
  }
}

/** `xml`: SVG and XHTML have other rules than HTML. When in doubt, something counts as a script. */
export function readPage(source: string, xml = false): Page {
  const text: string[] = [], attributes: string[] = [], facts = new Set<Fact>(), scripts: Page["scripts"] = [];
  /** `packed`: stood in a form that nobody can read. */
  const pages = [{ source, xml, packed: false }], code: { source: string; packed: boolean }[] = [];
  /** `data`: found so far in the script or attribute at hand, because what belongs together may be cut in pieces, but stands in one place. */
  let length = 0, data = 0, room = MAX_UNPACKED, read = 0, whole = true;

  for (let i = 0; i < MAX_PAGES && read < MAX_READ && pages.length; i++) {
    const page = pages.shift()!;
    read += page.source.length;
    parse(page.source, page.xml);
    for (const { source, packed } of code.splice(0)) if (source.trim()) run(source, packed || page.packed);
  }
  const words = plain(text.join(""));
  if (pages.length) whole = false;
  else {
    if (words.length < LITTLE_TEXT) facts.add("little-text");
    if (length < LITTLE_CODE) facts.add("little-code");
  }
  return { anywhere: [words, plain(attributes.join("")), ...scripts.map((s) => s.script)].join("\n"), facts, scripts, whole };

  function parse(source: string, xml: boolean) {
    /** `images`: how many are open here. The rules of XML also hold for an image within HTML. */
    let at = 0, style = false, images = Number(xml);
    while (at < source.length) {
      let tag = source.indexOf("<", at);
      if (tag < 0) tag = source.length;
      if (tag > at && !style) say(references(source.slice(at, tag)));
      const first = source.charCodeAt(tag + 1) | 32;
      if (!(first >= 97 && first <= 122)) { // not the start of an element
        const next = source[tag + 1];
        if (source.startsWith("<!--", tag)) at = after(source, ">", nextMatch(source, COMMENT_END, tag + 2));
        else if (images && source.startsWith("<![CDATA[", tag)) { at = after(source, "]]>", tag); if (!style) say(source.slice(tag + 9, at - 3)); }
        else if (next === "/" || next === "!" || next === "?") {
          at = after(source, ">", tag);
          const ended = !style && !images ? undefined : /^<\/(?:[^\s:>]+:)?(style|svg)/i.exec(source.slice(tag, tag + 30))?.[1]?.toLowerCase();
          if (ended) style = false;
          if (ended === "svg" && images) images--;
        } else at = tag + 1;
        continue;
      }
      let end = nextIn(source, NAME_END, tag + 1), name = source.slice(tag + 1, end).toLowerCase();
      if (images) name = name.slice(name.indexOf(":") + 1);
      for (let from = nextIn(source, NO_GAP, end); from < source.length && source[from] !== ">"; from = nextIn(source, NO_GAP, end)) {
        end = nextIn(source, NAME_END, from + 1);
        const key = source.slice(from, end).toLowerCase(), equals = nextIn(source, NO_BLANK, end);
        let value = "";
        if (source[equals] === "=") {
          const start = nextIn(source, NO_BLANK, equals + 1), quote = source[start] === '"' || source[start] === "'";
          end = quote ? after(source, source[start]!, start + 1) : nextIn(source, VALUE_END, start);
          value = quote ? source.slice(start + 1, end - 1) : source.slice(start, end);
        }
        attribute(name, key.slice(key.indexOf(":") + 1), references(value));
      }
      at = after(source, ">", end);
      const empty = source[at - 2] === "/";
      if (name === "svg" && !empty) images++;
      if (images ? name !== "script" || empty : !RAW.has(name)) { style ||= name === "style" && !empty; continue; }
      const stop = name === "script" ? scriptEnd(source, at, images > 0) : nextMatch(source, new RegExp(`</${name}(?=[\\s/>])`, "gi"), at);
      const inside = source.slice(at, stop);
      at = stop;
      if (name === "script") code.push({ source: references(inside.replace(/<!\[CDATA\[|\]\]>/g, "")), packed: false }); // also in HTML, where an image can stand among the tags
      else if (SHOWN.has(name)) say(references(inside));
    }
  }

  function say(s: string) {
    text.push(s);
    unpackAll(s);
  }

  function attribute(element: string, key: string, value: string) {
    const start = value.includes(":") ? value.slice(0, 200).replace(/[\0- ]+/g, "").toLowerCase() : "";
    if (key.startsWith("on") || start.startsWith("javascript:")) { code.push({ source: value, packed: false }); return; }
    if (key === "srcdoc") { pages.push({ source: value, xml: false, packed: false }); return; }
    if (start.startsWith("data:")) {
      if (element === "link") return; // a style sheet, a font or an icon
      const comma = value.indexOf(",") + 1, type = value.slice(0, comma), body = percents(value.slice(comma));
      data = NOTE.test(type) ? -Infinity : 0;
      const inside = /;\s*base64\s*,$/i.test(type) ? unpack(body.replace(/\s+/g, "")) : body, page = FRAMES.has(element) && /html|xml/i.test(type);
      if (page || /javascript|ecmascript/i.test(type)) {
        if (inside === undefined) whole = false;
        else if (inside !== null && page) pages.push({ source: inside, xml: false, packed: inside !== body });
        else if (inside !== null) code.push({ source: inside, packed: inside !== body });
      }
      value = type;
    } else unpackAll(value);
    attributes.push(`[${key}=${value}]`);
  }

  /** Unpacks `s` if it is nothing but base64. Returns whether it was. */
  function unpackAll(s: string): boolean {
    if (s.length < 16 || !/^\s*[\w+/-]{16}/.test(s)) return false; // most are short or begin otherwise
    s = s.replace(LINE_ENDS, "").trim();
    if (nextIn(s, NO_BASE64, 0) < s.length - 2) return false;
    data = 0;
    unpack(s);
    return true;
  }

  /** Notes what this data is. Returns the text in it, null if it is something else, or undefined if it is too much to read. */
  function unpack(s: string, read: (s: string) => Uint8Array | null = fromBase64): string | null | undefined {
    // Most short pieces are only names, so their first letters are tried before all else.
    if (read === fromBase64 && s.length < 64 && !/^[\t\n\r -~]*$/.test(binary(s.slice(0, 8)))) return null;
    const fits = s.length <= START || (room -= s.length) >= 0, b = read(fits ? s : s.slice(0, START));
    if (!b) return null;
    const start = String.fromCharCode(...b.subarray(0, 1000));
    if (contentKind(b, 1e9) !== "other" || !isPicture(start) && (data += b.length) >= MUCH_DATA) facts.add("embedded-file");
    return fits ? textIn(b) : /[\0-\x08\x0e-\x1f\x7f]/.test(start) ? null : undefined;
  }

  function run(source: string, packed: boolean) {
    if (source.length < 16) { length += source.length; scripts.push({ script: plain(source), facts: new Set() }); return; } // too short to hide anything
    const own = new Set<Fact>(), more: string[] = [];
    const reveal = (t: string | null | undefined) => {
      if (t === undefined) whole = false;
      if (!t) return "";
      if (/^\s*(?:https?:)?\/\/[\w-]/i.test(t)) own.add("encoded-address");
      if (!/<(?:script|body|html|svg|iframe)\b/i.test(t)) return t;
      pages.push({ source: t, xml: false, packed: true });
      return "";
    };
    if (unpackAll(source)) return; // data that a script reads
    source = source.replace(LINE_ENDS, "");
    const s = escapes(source).replace(PLUS, ""), start = s.slice(0, START), forms = [s];
    length += s.length;
    // What a script puts together: the pieces of a list, or letters in reverse order.
    if (/\.join\(\s{0,9}["'`]{2}/.test(s)) forms.push(start.replace(COMMA, ""));
    if (s.includes(".reverse()")) forms.push([...start].reverse().join(""));
    const most = Math.max(...forms.map((form) => addresses(form.slice(0, START))));
    if (most && (packed || most > addresses(signs(source)))) own.add("encoded-address");
    for (const form of forms) {
      data = 0;
      PACKED.lastIndex = 0;
      for (let m = PACKED.exec(form); m; m = PACKED.exec(form)) {
        const quoted = m[0].length === 1, from = m.index + Number(quoted), end = nextIn(form, quoted ? NO_BASE64 : NO_CODE, from), piece = form.slice(from, end);
        PACKED.lastIndex = end;
        if (quoted && !/^={0,2}["'`|]/.test(form.slice(end, end + 3))) continue;
        if (form === s && piece.length >= 64) length -= piece.length;
        const note = NOTE.test(form.slice(Math.max(from - 99, 0), from)), before = data;
        if (note) data = -Infinity;
        const t = unpack(piece, !quoted ? fromCodes : /[^\da-f]/i.test(piece) ? fromBase64 : fromHex);
        if (note) data = before;
        else if (t && !isPicture(t.slice(0, 1000))) facts.add("embedded-file");
        more.push(reveal(t));
      }
    }
    const readable = percents(forms.join("\n"), reveal);
    scripts.push({ script: plain([readable, ...more].join("\n")), facts: own });
  }
}
