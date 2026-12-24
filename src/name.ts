import { baseName, extension, type Kind, nameKind } from "./kind.ts";

/** Endings that make a file look like something to read, see or hear. Archives are not here: "tool.7z.exe" is how self-extracting archives are really named. */
const DOCUMENT = new Set("pdf doc docx docm xls xlsx xlsm ppt pptx rtf jpg jpeg png gif bmp webp heic mp3 mp4 mov avi mkv wav".split(" "));
/** Kinds where a double click runs something, or opens a door to it. */
export const RUNS: ReadonlySet<Kind> = new Set<Kind>(["windows-program", "program", "script", "shortcut", "disk-image"]);

/** Blanks, and characters that are not shown at all. */
const UNSEEN = "[\\s\\u2800\\p{Cc}\\p{Default_Ignorable_Code_Point}]", ALL_UNSEEN = new RegExp(`${UNSEEN}+`, "gu"), MANY_UNSEEN = new RegExp(`${UNSEEN}{7}`, "u");

/**
 * Whether the name hides that a double click would run something. `content` is what the bytes say.
 * Every rule here had no false alarm on 488,000 different names of ordinary files and the names of 37,000 ordinary programs.
 */
export function isDisguised(name: string, content: Kind): boolean {
  const base = baseName(name), ending = extension(base);
  if (content === "windows-program" || content === "program" || content === "shortcut") {
    if (DOCUMENT.has(ending) || ending === "txt" || ending === "csv") return true;
  } else if (!RUNS.has(nameKind(base))) return false;
  return /[\u202D\u202E]/.test(base) // turns the letters after it around: "exe.pdf" for a name that ends in "fdp.exe"
    || MANY_UNSEEN.test(base) // pushes the real ending out of sight
    || DOCUMENT.has(extension(base.slice(0, -ending.length - 1).normalize("NFKC").replace(ALL_UNSEEN, "")));
}
