# Kanshiki（鑑識）

**危険なファイルを、どこにも送らずに、ブラウザの中で見つけて知らせます。**

エンドツーエンド暗号化のサービスは、運んでいるファイルを検査できません。サーバーから中身が見えないからです。このライブラリは、中身が読める場所、つまり保存しようとしている人のブラウザの中で、ファイルを調べます。ファイルを動かすことはなく、ファイルについての情報がページの外へ出ることもありません。

**[ブラウザで試す](https://ikenokazuki.github.io/kanshiki/)** · [English](README.md) · [精度の測り方（英語）](docs/ACCURACY.md)

<img src="docs/images/demo.ja.png" width="560" alt="試せるページ。invoice.pdf.exe が入った ZIP を調べて、「危険なファイルの疑いがあります。開かないでください。」と出ているところ">

## 分かること

| 結論 | 見つかったもの |
|---|---|
| `threat` | ウイルスに似た Windows のプログラム。または、開くと動くことを名前で隠しているファイル（`請求書.pdf.exe`、`写真.jpg` と名乗るプログラム、文字の並びを逆にした名前） |
| `caution` | 開くと何かが動くファイル。プログラム、スクリプト、ショートカット、ディスクイメージ。または、行き先を隠したまま別のページを開く Web ページや SVG 画像 |
| `unchecked` | 確かめられなかったものがある。パスワード、対応していない書庫、壊れたファイル、大きすぎる、時間切れ |
| `nothing-found` | 名前と種類に不自然な点がない。**安全という意味ではありません** |

ZIP は開いて中を調べ、その中の ZIP も調べます。確かめられなかったものは、結論が何であっても必ず一覧に出ます。

ZIP の中には、検査の道具と、あとで展開する道具とで、違うファイルが見えるように細工されたものがあります。このライブラリは、展開の道具がたどると分かっている読み方をすべてたどり、そのような ZIP を「壊れている」（`broken`）とも伝えます。[試し方（英語）](docs/ACCURACY.md#archives-that-contradict-themselves)

## どれくらい当たるか

| | 結果 |
|---|---|
| 2026 年 11〜12 月に出回った本物のウイルス（Windows のプログラム 292 本） | **153 本に気付いた（52%）** |
| 学習に使っていない配布元の、普通の Windows のプログラム（4,342 本） | 誤った警告 20 本（0.46%） |
| Windows のソフトが入った普通の ZIP（1,877 個） | 誤った警告 6 個（0.32%） |
| 普通の Web ページ（9,158 件）と SVG 画像（1,290 件） | 誤った警告 2 件と 0 件（0.02% と 0%） |
| ページに加わる大きさ（圧縮後） | 22 KB。判定するプログラムがあるときだけ、さらに 322 KB |
| 10 MB のプログラムにかかる時間 | 0.2〜0.4 秒（小さなサーバーの上のブラウザで） |

**新しいウイルスのおよそ半分は見逃します。** 人をだます Web ページや SVG 画像にどれくらい気付けるかは、まだ数字で言えません。何も検査がなかった場所に目を 1 つ増やすためのもので、パソコンのウイルス対策ソフトの代わりにはなりません。[測り方と弱いところ](docs/ACCURACY.md)も公開しています。

## 使い方

```bash
npm install kanshiki
```

```js
import { scanFile } from "kanshiki";
import { describe } from "kanshiki/messages";

const report = await scanFile(file, { name: "請求書.zip" }); // Blob か File。File なら名前は省けます

if (report.verdict !== "nothing-found") {
  const { title, lines } = describe(report, "ja"); // "en" も選べます
  showWarning(title, lines);
}
```

結果は次の形です。

```js
{
  verdict: "threat",
  findings: [
    { code: "disguised", level: "threat", path: ["請求書.zip", "請求書.pdf.exe"], count: 1 },
    { code: "script", level: "caution", path: ["請求書.zip", "tools/run.js"], count: 3 }, // 3 件のうちの 1 件目
  ],
  unchecked: [{ reason: "encrypted", path: ["請求書.zip", "memo.txt"], count: 2 }],
  knowsUntil: "2024-10-18", // プログラムを判定したときだけ
}
```

`code` は、決まった数語のどれかか、[規則](rules/README.md)の名前です。`describe()` が、それぞれを文にします。

`knowsUntil` は、モデルがいつまでのウイルスを知っているかの日付です。90 日より前になると、`describe()` が「新しいウイルスには気付けないことがあります」と書き足します。いまのモデルでは、いつも書き足されます。

結果に入る名前は、調べたファイルから来たものです。HTML としてではなく、必ず文字として表示してください。`describe()` は、文字の並びを逆にする制御文字を、見える印に置き換えます。

### `scanFile(file, options)` の設定

| 設定 | 意味 |
|---|---|
| `name` | ファイルの名前。`Blob` では必要です。ダブルクリックで何が起きるかは、名前で決まるためです |
| `signal` | 検査をやめるための `AbortSignal`。順番を待っている間でも、すぐにやめられます |
| `timeout` | ミリ秒。省くと 30,000。時間が来ても、それまでに見つけたものは返します |
| `worker`、`model` | `worker.js` と `model.bin` の置き場所。組み立ての道具が自動で置かないときに使います。そこにあるモデルが読めなければ、同梱のモデルを使います |

検査は 1 回ごとに専用の Web Worker で動き、終わると Worker も終わります。同時に頼んだ検査は、順番に行います。

### 2 つの追加ファイルの置き方

Vite と webpack 5 は、`worker.js` と `model.bin` を自動で置きます。ほかの道具では、`kanshiki/worker` と `kanshiki/model.bin` をサーバーに写し、場所を指定してください。

```js
await scanFile(file, { name, worker: "/assets/kanshiki-worker.js", model: "/assets/kanshiki-model.bin" });
```

どちらも、ページと同じ配布元に置く必要があります。CSP は `script-src 'self'; worker-src 'self'; connect-src 'self'` で足ります。

### ブラウザの外で使う

```js
import { readFile } from "node:fs/promises";
import { scan, unpackModel } from "kanshiki/core";

const model = async () => unpackModel(await readFile(new URL(import.meta.resolve("kanshiki/model.bin"))));
const report = await scan(new Blob([await readFile("setup.exe")]), { name: "setup.exe", model });
```

## できないこと

- **中身まで見るのは、Windows のプログラム、Web ページ、SVG 画像だけです。** 文書、PDF、スクリプトは、種類と名前だけを見ます。
- **Web ページと SVG 画像について知っている手口は、まだ 1 つだけです。** 行き先を隠したまま別のページを開く、というものです。そうしない偽のログイン画面などには気付きません。ほかの 2 つの手口の[規則](rules/README.md)は、まだ試験中です。判定のモデルも試しましたが、実際に添付されたファイルでは通用しなかったので、入れていません。
- パスワード付きの ZIP、RAR、7z などの書庫は開けません。`unchecked` に出します。パスワード付きの ZIP でも、中のファイルの名前は調べます。
- 30 MB を超えるプログラムと、10 MB を超えるページは判定しません。中に何十ものページを抱えたページは、途中までしか読みません。どちらも `unchecked` に出します。
- 署名は確かめません。いちばん弱いのは署名のあるウイルスで、51 本のうち 10 本しか気付けませんでした。
- モデルと規則を手に入れた人は、検査を通り抜けるようにファイルを作り変えられます。これは、受け取る側で動くどの検査にも言えることです。

上限: 書庫の入れ子は 5 段（中の書庫は、重なっている分の合計で 64 MB まで）、ファイルとフォルダーは合わせて 10,000 件、展開の合計は 512 MB。

## 対応するブラウザ

Chrome と Edge は 103、Firefox は 114、Safari は 16.4 以降です。試験は Chromium 160、Firefox 162、WebKit 27 で行い、計算の結果は最後の桁まで同じでした。実物のスマートフォンでは試していません。

## 参加する

新しい手口の規則は、小さなファイル 1 つで書けます。コードは要りません。ほかにも 1 回で終わる参加の仕方と、準備の手順を [CONTRIBUTING.md](CONTRIBUTING.md)（英語）に、これからの予定を [ROADMAP.md](ROADMAP.md)（英語）に書いています。issue と PR は日本語でもかまいません。手元で試すには `bun run demo` を使います。

このリポジトリに、本物のウイルスは入っていません。試験では、危険なものと形だけが似た無害なファイルを、その場で作ります。中を見ていない部分があるのに、何も言わずに通してしまうファイルを見つけたら、[公開せずに知らせてください](SECURITY.md)。

## ライセンス

[Apache-2.0](LICENSE)。モデルの学習には、[EMBER2024](https://github.com/FutureComputing4AI/EMBER2024) が公開している特徴の値を使いました。[NOTICE](NOTICE) と [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES) も見てください。
