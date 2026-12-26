/** Short sentences for people who are about to open a file. They never say that a file is safe, because a scan cannot know that. */
import { sentences } from "./rules.ts" with { type: "macro" };
import type { Report } from "./scan.ts";

export type Language = "en" | "ja";
export interface Message { title: string; lines: string[] }

const TITLES: Record<Report["verdict"], Record<Language, string>> = {
  threat: { en: "This may be malware. Do not open it.", ja: "危険なファイルの疑いがあります。開かないでください。" },
  caution: { en: "Opening this can run a program. Open it only if you expected it and know who sent it.", ja: "開くとプログラムが動くことがあります。心当たりのある相手からの、予定どおりのファイルのときだけ開いてください。" },
  unchecked: { en: "Part of this could not be checked.", ja: "確かめられなかった部分があります。" },
  "nothing-found": { en: "Nothing unusual about its name and type. Whether its contents are safe is not known.", ja: "名前と種類に、不自然な点はありませんでした。中身が安全かどうかは分かりません。" },
};

/** If nothing was found but what pages do. */
const PAGE: Record<Language, string> = {
  en: "This page behaves like pages that trick people. Open it only if you expected it and know who sent it, and do not do what it tells you.",
  ja: "人をだますページと同じ動きがあります。心当たりのある相手からの、予定どおりのファイルのときだけ開き、書いてある操作はしないでください。",
};

const RULES: Record<string, Record<Language, string>> = sentences();
const LINES: Record<string, Record<Language, string>> = {
  ...RULES,
  "suspicious-program": { en: "resembles known malware", ja: "既知のウイルスに似ています" },
  disguised: { en: "hides behind its name that it can run", ja: "開くと動くファイルなのに、名前で別の種類に見せかけています" },
  program: { en: "is a program", ja: "プログラムです" },
  script: { en: "is a script, which runs when it is opened", ja: "開くと動く命令のファイル（スクリプト）です" },
  shortcut: { en: "is a shortcut, which can start something else", ja: "別のものを起動できるショートカットです" },
  "disk-image": { en: "is a disk image, which can hold programs", ja: "プログラムを含められるディスクイメージです" },
  encrypted: { en: "is protected by a password, so its contents were not checked", ja: "パスワードがかかっているので、中身を確かめられません" },
  "too-large": { en: "is too large to be checked completely", ja: "大きすぎるため、すべては確かめられません" },
  unsupported: { en: "is packed in a way that cannot be checked", ja: "確かめられない形式でまとめられています" },
  broken: { en: "is damaged or contradicts itself", ja: "壊れているか、つじつまが合いません" },
  timeout: { en: "took too long to check", ja: "時間内に確かめられませんでした" },
  "no-model": { en: "is a program that could not be judged, because part of the scanner did not load", ja: "検査に使うデータを読み込めず、プログラムの中身を確かめられませんでした" },
};

const OLD_AFTER = 90 * 86_400_000;
const OLD: Record<Language, (day: string) => string> = {
  en: (day) => `Programs were judged with data from ${day}. Newer malware may go unnoticed.`,
  ja: (day) => `プログラムの判定に使ったデータが古くなっています（${day} まで）。新しいウイルスには気付けないことがあります。`,
};

/** Characters that turn text around or cannot be seen are how names lie, so they are shown as a mark. A long name keeps its ending, which tells what it is. */
function visible(name: string): string {
  const shown = name.replace(/[\p{Cc}\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/gu, "\uFFFD");
  return shown.length > 80 ? `${shown.slice(0, 39)}…${shown.slice(-40)}` : shown;
}

export function describe(report: Report, language: Language, now = Date.now()): Message {
  const { knowsUntil } = report, known = knowsUntil !== undefined && now - Date.parse(knowsUntil) <= OLD_AFTER;
  const line = ({ path, count, key }: { path: string[]; count: number; key: string }) => {
    const where = path.map(visible).join(" › "), what = LINES[key]?.[language] ?? key;
    if (language === "ja") return `「${where}」${count > 1 ? `ほか ${count - 1} 件` : ""}: ${what}`;
    return `“${where}” ${what}${count > 1 ? ` (and ${count - 1} more)` : ""}`;
  };
  return {
    title: (report.findings.length && report.findings.every((f) => f.code in RULES) ? PAGE : TITLES[report.verdict])[language],
    lines: [...report.findings.map((f) => line({ ...f, key: f.code })), ...report.unchecked.map((u) => line({ ...u, key: u.reason })), ...(knowsUntil !== undefined && !known ? [OLD[language](knowsUntil)] : [])],
  };
}
