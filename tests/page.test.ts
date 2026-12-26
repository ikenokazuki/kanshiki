import { describe, expect, test } from "bun:test";
import { type Condition, decodePage, matches, type Page, readPage } from "../src/page.ts";

const b64 = (s: string | Uint8Array) => Buffer.from(s).toString("base64"), utf8 = (s: string) => new TextEncoder().encode(s);
const scripts = (html: string, xml = false) => readPage(html, xml).scripts.map((s) => s.script).filter((s) => s.length);
const hidden = (html: string) => readPage(html).scripts.some((s) => s.facts.has("encoded-address"));
const latin1 = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const noise = (n: number) => { let x = 1; return Uint8Array.from({ length: n }, () => (x = x * 48271 % 2147483647) >> 8); };

describe("the places", () => {
  test("the layout of a page and tags inside a word do not matter", () => {
    expect(readPage("<p>Press <kbd>W<b>in</b></kbd>&nbsp;+\n R, then C&#116;rl&plus;V").anywhere).toContain("presswin+r,thenctrl+v");
    expect(readPage("<p>po\u200bwer\u00adshell ＷＩＮ&thinsp;+&ZeroWidthSpace;ﾀﾞ p&eacute;gala").anywhere).toContain("powershellwin+ダpégala");
  });
  test("scripts, event attributes and javascript: addresses stand each on their own", () => {
    expect(scripts(`<body onload="a()"><script>b()</script><a href=" java\nscript:c()">x</a><img src=x onerror=d()>`).sort()).toEqual(["a()", "b()", "d()", "javascript:c()"]);
  });
  test("a script ends where a browser ends it", () => {
    expect(scripts("<script>a('<p></p>')</SCRIPT >b()<script>c()</script\n>")).toEqual([`a("<p></p>")`, "c()"]);
    expect(scripts("<script>never closed")).toEqual(["neverclosed"]);
    expect(scripts("<!-- <script>a()</script> --><script>b()</script>")).toEqual(["b()"]);
    expect(scripts("<!-- --!><script>b()</script><!--><a = onclick=c()>").sort()).toEqual(["b()", "c()"]); // wrong, but browsers read it
  });
  // What Chromium 148 does with these pages when it opens them.
  test.each([
    [false, "<title><script>a()</script></title>"], [false, "<style><script>a()</script></style>"], [false, "<style/><script>a()</script>"], [false, "<noscript><script>a()</script></noscript>"], [false, "<xmp><script>a()</script></xmp>"], [true, "<select><script>a()</script></select>"],
    [true, "<svg><title><script>a()</script></title></svg>"], [true, "<svg><style><script>a()</script></style></svg>"], [true, "<svg><style/><script>a()</script></svg>"], [true, "<svg><textarea/><script>a()</script></svg>"], [true, "<svg><svg></svg><title><script>a()</script></title></svg>"], [false, "<svg></svg><style><script>a()</script></style>"],
    [true, "<![CDATA[><script>a()</script>"], [false, "<svg><![CDATA[><script>a()</script>]]></svg>"], [true, "<script><!--<script></script>\na()</script>"], [false, "<script><!-- --><script></script>\na()</script>"],
  ] as const)("runs a() (%p): %s", (runs, html) => { expect(scripts(html).some((s) => s.includes("a()"))).toBe(runs); });
  test("SVG images follow the rules of XML", () => {
    expect(scripts(`<svg xmlns:s="x"><script href="a"/><s:script><![CDATA[a("</script>")]]></s:script><style>p{}</style><rect onclick="b&#40;)"/></svg>`, true).sort()).toEqual([`a("</script>")`, "b()"]);
    expect(scripts("<svg><script><!-- </script> --> a()</script></svg>", true)[0]).toEndWith("a()");
    expect(readPage(`<svg><style>.much{}</style><title>T</title><text>Hi</text></svg>`, true).anywhere).toStartWith("thi\n");
  });
  test("simple disguises of code are undone", () => {
    expect(scripts(String.raw`<script>window["lo" + 'cat' +"\x69\u006f\u{6e}"] = 1; f(unescape("%70%u006f%77er"))</script>`)).toEqual([`window.location=1;f(unescape("power"))`]);
    expect(scripts(`<script>eval(atob("${b64("navigator.clipboard")}"))</script>`)[0]).toContain("navigator.clipboard");
    expect(scripts(`<script>eval("${Buffer.from("navigator.clipboard").toString("hex")}")</script>`)[0]).toContain("navigator.clipboard");
    expect(scripts(`<script>words = "${b64("press these keys")}|${b64("the Windows key and R")}".split("|").map(atob)</script>`)[0]).toContain("pressthesekeysthewindowskeyandr");
    expect(scripts(`<script>eval(String.fromCharCode(${[..."powershell"].map((c) => c.charCodeAt(0)).join(", ")}))</script>`)[0]).toContain("powershell");
  });
  test("what a script puts together is searched, too", () => {
    expect(scripts(`<script>f(["po", "wer", "sh", "ell"].join(""))</script>`)[0]).toContain("powershell");
    expect(scripts(`<script>f("llehsrewop".split("").reverse().join(""))</script>`)[0]).toContain("powershell");
    expect([...readPage(`<script>x = [${b64(Uint8Array.from([80, 75, 3, 4, ...noise(60)])).match(/.{1,8}/g)!.map((s) => `"${s}"`).join()}].join("")</script>`).facts]).toContain("embedded-file");
  });
  test("attributes can be told apart from text", () => {
    expect(readPage(`<a href="search-ms:x">a</a><svg><a xlink:href='b'></svg><input type=password disabled>`).anywhere).toContain("[href=search-ms:x][href=b][type=password][disabled=]");
  });
  test("pages inside a page are read, too", () => {
    for (const inside of [`<iframe srcdoc="<script>a()</script>">`, `<iframe src="data:text/html;base64,${b64("<script>a()</script>")}">`, `<iframe src="data:text/html,%3Cscript>a()%3C/script>">`, `<script>document.write(atob("${b64("<body><script>a()</script>")}"))</script>`]) expect(scripts(inside)).toContain("a()");
  });
});

describe("the facts", () => {
  test("encoded-address: a script with a web address that nobody can read", () => {
    const address = "https://example.com/a";
    for (const code of [`atob("${b64(address)}")`, `atob("${b64(address).slice(0, 9)}" + "${b64(address).slice(9)}")`, `h("${Buffer.from(address).toString("hex")}")`, `f([${[...utf8(address)].join()}])`, `f([${[...utf8(address)].join(" , ")},\n])`, `unescape("${[...utf8(address)].map((c) => `%${c.toString(16)}`).join("")}")`]) expect(hidden(`<script>location = ${code}</script>`)).toBe(true);
    expect(hidden(`<script>location = "${address}"; atob("${b64("just a sentence")}")</script><a href="${address}">`)).toBe(false);
    // Put together while the script runs.
    for (const code of [`"ht" + "tps://exam" + "ple.com/a"`, `["https", "://exam", "ple.com"].join("")`, `"${[...address].reverse().join("")}".split("").reverse().join("")`, `"${[...address].map((c) => `\\x${c.charCodeAt(0).toString(16)}`).join("")}"`, `"https://exam" + "ple.com/a"`, `["https://exam", "ple.com"].join("")`]) expect(hidden(`<script>location = ${code}</script>`)).toBe(true);
    for (const page of [`<script>location = "${address}"</script>`, `<body><script>location = "${address}"</script>`]) expect(hidden(`<script>document.write(unescape("${[...utf8(page)].map((c) => `%${c.toString(16)}`).join("")}"))</script>`)).toBe(true);
    expect(hidden(`<script src="data:text/javascript;base64,${b64(`location = "${address}"`)}"></script>`)).toBe(true);
    // Written in the usual ways, so that anybody can read it.
    for (const code of [String.raw`"https\x3A\x2F\x2Fexample.com\x2Fa"`, `(secure ? "https://ssl" : "http://www") + ".example.com"`, `"https://" + location.host`, `["${address}", "${address}"].join("")`, `"${address}".split("").reverse().join("")`, `"https://localhost" + path`, `"http://intranet"`, `"http://intranet" + path; open("http://intranet", "_blank"); list.join("")`, `"https://tile" + n + ".example.com/1.png"`, `"https://cdn" + ".example.com/a.js"`, `["https://www", ".example.com"].join("")`, `location.href.replace("http://", "https://"); text = lines.join("")`,
      String.raw`JSON.parse("{\u0022url\u0022: \u0022https://example.com/a\u0022}").url`, String.raw`'\x3ca href=\x27https://example.com/a\x27\x3e'`, `["${"\\u3042".repeat(11_000)}", "${address}"]`]) expect([code.slice(0, 80), hidden(`<script>location = ${code}</script>`)]).toEqual([code.slice(0, 80), false]);
  });
  const facts = (html: string) => [...readPage(html).facts];
  test("embedded-file: programs, archives and much data that is not a picture", () => {
    const zip = Uint8Array.from([80, 75, 3, 4, ...noise(60)]), png = Uint8Array.from([137, 80, 78, 71, 13, 10, 26, 10, ...noise(5000)]);
    for (const html of [`<script>x="${b64(zip)}"</script>`, `<a download href="data:application/zip;base64,${b64(zip)}">`, `<input type=hidden value="${b64(noise(2000))}">`, `<p hidden>${b64(noise(2000))}</p>`, `<script>x=[${noise(2000).join()}]</script>`, `<script>x="${b64("Hello world!")}"</script>`, `<script type="text/plain">\n${b64(noise(1500))}\n</script>`, `<a download="a.txt" href="data:text/plain;base64,${b64(zip)}">`, `<script>x="${b64(noise(4e6))}"</script>`, `<script>x=[${[...zip].map((n) => `0x${n.toString(16)}`).join(", ")}]</script>`, `<textarea hidden>\n${b64(noise(2000)).replace(/.{76}/g, "$&\n")}\n</textarea>`, `<script>x=\`${b64(noise(2000)).replace(/.{64}/g, "$&\n")}\`</script>`, `<script>x=["${Array.from({ length: 50 }, (_, i) => b64(noise(3000).slice(i * 60, i * 60 + 60))).join('","')}"]</script>`]) expect(facts(html)).toContain("embedded-file");
    const svg = `<?xml version="1.0"?>\n<!-- made by hand -->\n<svg>${"<g/>".repeat(1000)}</svg>`;
    for (const html of [`<img src="data:image/svg+xml;base64,${b64(svg)}">`, `<meta content="${b64(noise(900))}">`.repeat(10), `<a download="a.csv" href="data:text/csv;base64,${b64("1,2\n".repeat(1000))}">`, `<meta content="${b64("just a sentence")}">`, `<a onclick="save('data:text/csv;base64,${b64("1,2\n".repeat(1000))}')">`, `<script>x="data:image/svg+xml;base64,${b64(svg)}"</script>`, `<img src="data:image/png;base64,${b64(png)}">`, `<link href="data:text/css;base64,${b64("p {} ".repeat(1000))}">`, `<script>x="${b64(png)}"</script>`, `<script>x="${b64(noise(100))}"</script>`, `<script>x="${"text ".repeat(1000)}"</script>`, `<script>x=[${Array.from(noise(2000), (n) => n + 1).join()}]</script>`]) expect(facts(html)).not.toContain("embedded-file");
  });
  test("little-text and little-code", () => {
    expect(facts("<p>Loading</p><script>a()</script>")).toEqual(["little-text", "little-code"]);
    expect(facts(`<p>${"word ".repeat(150)}</p><script>${"a();".repeat(10_000)}</script>`)).toEqual([]);
    expect(facts("<iframe srcdoc=a></iframe>".repeat(60))).toEqual([]); // too many to read them all
  });
  test("whole: says when there was more to read", () => {
    const code = b64("a(); ".repeat(20_000)), much = `<video src="data:video/mp4;base64,${b64(noise(3.1e6))}"></video>`, whole = (html: string) => readPage(html).whole;
    for (const html of ["<iframe srcdoc=a></iframe>".repeat(60), `${much}<script>eval(atob("${code}"))</script>`, `${much}<script src="data:text/javascript;base64,${code}"></script>`, `${much}<iframe src="data:text/html;base64,${code}"></iframe>`]) expect([html.slice(-60), whole(html)]).toEqual([html.slice(-60), false]);
    for (const html of ["<iframe srcdoc=a></iframe>".repeat(40), `<script>eval(atob("${code}"))</script>`, much + much, `${much}<a download="a.csv" href="data:text/csv;base64,${code}">`]) expect([html.slice(-60), whole(html)]).toEqual([html.slice(-60), true]);
  });
  test("little-text and little-code, with data", () => {
    expect(facts(`<title>x</title><style>${"p { color: red } ".repeat(100)}</style><script>x="${b64("word ".repeat(10_000))}"</script>`)).toEqual(["embedded-file", "little-text", "little-code"]);
  });
});

describe("matches", () => {
  const page: Page = { anywhere: "one two\ncopy\ngo", whole: true, facts: new Set(["little-text"]), scripts: [{ script: "copy", facts: new Set() }, { script: "go", facts: new Set(["encoded-address"]) }] };
  const cases: [string, Condition[], boolean][] = [
    ["every condition is needed", [{ anywhere: ["one"] }, { anywhere: ["three"] }], false],
    ["one word of a condition is enough", [{ anywhere: ["three", "two"] }, { script: ["go", "stop"] }], true],
    ["a condition can be met in different places", [{ script: ["x"], fact: ["little-text"] }, { script: ["x"], anywhere: ["one"] }], true],
    ["conditions about scripts mean the same script", [{ script: ["copy"] }, { script: ["go"] }], false],
    ["so do facts about scripts", [{ script: ["copy"] }, { fact: ["encoded-address"] }], false],
    ["and are met by one that has it all", [{ script: ["go"] }, { fact: ["encoded-address"] }, { fact: ["little-text"] }], true],
  ];
  for (const [name, all, result] of cases) test(name, () => expect(matches(all, page)).toBe(result));
});

test("the text is read in the encoding that a browser takes", () => {
  const sjis = Uint8Array.from([...utf8('<meta charset="shift_jis">'), 0x83, 0x65, 0x83, 0x58, 0x83, 0x67]);
  expect(decodePage(sjis)).toEndWith("テスト");
  for (const [label, bom] of [["utf-16le", [0xff, 0xfe]], ["utf-16be", [0xfe, 0xff]]] as const) {
    const bytes = (s: string) => [...s].flatMap((c) => { const n = c.charCodeAt(0); return label === "utf-16le" ? [n & 255, n >> 8] : [n >> 8, n & 255]; });
    expect(decodePage(Uint8Array.from([...bom, ...bytes("<p>é")]))).toBe("<p>é");
    expect(decodePage(Uint8Array.from(bytes("<?xml?>é")))).toBe("<?xml?>é");
    expect(decodePage(Uint8Array.from(bytes("<p>")))).toContain("\0"); // a browser does not see it either
  }
  expect(decodePage(latin1("\0<p>a"))).toEndWith("<p>a");
  for (const label of ["utf-16", "unicode", "ucs-2"]) expect(decodePage(utf8(`<meta charset=${label}>é`))).toEndWith("é"); // it could not say so if it were true
  expect(decodePage(latin1(`<!-- charset=euc-jp --><script charset="utf-8"></script><meta http-equiv=content-type content="text/html; charset=shift_jis">\x82\xa0`))).toEndWith("あ");
  expect(decodePage(latin1(`<?xml version="1.0" encoding="shift_jis"?>\x82\xa0`))).toEndWith("あ");
  expect(decodePage(utf8("<meta charset=nonsense>é"))).toEndWith("é");
  expect(decodePage(new Uint8Array())).toBe("");
});

test("no input keeps it busy", () => {
  const fill = (s: string) => s.repeat(500_000 / s.length);
  const inputs = ["<", "<a ", "<p>", "<svg>", `<a x="`, "<a '", "<!--", "<script>", "<style>", "<svg><script><![CDATA[", "&", "&#", "%4", "<a onclick=x>", `<script>"+"</script>`, "<iframe srcdoc=a>"].map((s) => fill(s));
  inputs.push(`<a ${fill(" ")}`, `<a${fill("/")}`, `<a ${fill("= ")}`, `<${fill("a")}`, `<script>"${fill("a")}`, `<script>"${fill(" ")}`, `<script>${fill('"aaaaaaaaaaaaaaaa')}`, `<script>${fill("1,")}`, `<script>${fill("1 ,")}`, `<script>${fill("1  ")}`, `<script>${fill('"41')}`, `<script>${fill("\\u")}`, `<iframe srcdoc="${fill("&lt;iframe srcdoc=&quot;")}`,
    `${"a".repeat(50)}${fill("\n")}`, `${"a".repeat(50)}\n${fill(" ")}`, fill(`${"a".repeat(50)}\n`), fill("--"), `<svg><script>${fill("</")}`, `<svg>${fill("<script></script>")}`, `<svg><script>${fill("<![CDATA[]]>")}`, `<a href="data:;base64,${fill("=")}a">`, `<p>a${fill("\u0301\u0323")}`, `<p>${fill("\ufdfa")}`, `<script>${fill("%c3x")}`, `<script>"${fill("ab")}`, `<script>${fill("0x1,")}`, `<svg><script>${fill("</x:")}`, `<script>${fill('"//a."')}`, `<script>${fill(`"//a"${" ".repeat(99)},`)}`, `<script>"//a.";${fill("\\x2f")}`);
  for (const xml of [false, true]) for (const input of inputs) {
    const start = performance.now();
    readPage(input, xml);
    expect([input.slice(0, 30), performance.now() - start < 1500]).toEqual([input.slice(0, 30), true]);
  }
}, 60_000);
