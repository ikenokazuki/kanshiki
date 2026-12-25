"""Tells attack tools, game cheats and piracy tools from ordinary software, by what their makers say about them and never by a score.

They are made of the same parts as malware, and the model may report them. So it must not learn from them what ordinary software looks like."""
import re

_KINDS = {kind: re.compile(pattern, re.I) for kind, pattern in {
    "cheat": r"(?<!anti )\b(aim ?bot|wall ?hack|trigger ?bot|(?<!anti )(?<!anti-)cheat(s|er|ing)?(?! ?sheet)|(game|external|internal) hacks?|hwid ?(spoof\w*|chang\w*)|spoofer"
             r"|(dll|code|process|shell ?code) ?inject(or|ion)|injector|kd ?mapper|manual ?map(per)?)\b|外挂|注入器|作弊",
    "malware": r"\b(rat|remote access trojan|stealer|(token|password|cookie|info) ?grabber|key ?logger|ransomware|botnet|backdoor|root ?kit|boot ?kit|crypter|fud|shell ?code|reverse shell|c2"
               r"|command and control|implant|dropper)\b|木马|免杀|远控|勒索",
    "attack": r"\b(exploit(s|ation|ing)?|privilege escalation|priv ?esc|lpe|red ?team(ing)?|pen ?test(ing|er)?|penetration test(ing)?|offensive|mimikatz|lsass"
              r"|(uac|amsi|edr|av|antivirus|defender) ?bypass|bypass(es|ing)? (uac|amsi|edr|av|antivirus|defender|windows defender)|evasion|pwn(ed|er|ing)?|cve \d+|phishing|ddos|flooder|stresser|booter"
              r"|brute ?forc(e|er|ing)|nuker)\b|提权|渗透|漏洞利用",
    "piracy": r"\b(key ?gen(erator)?s?|serial generator|crack(ed|er|ing|s)?|(windows|office|kms) activat(or|ion)|kms ?(activat\w*|auto\w*|pico|server|tools?)|license bypass"
              r"|bypass(es|ing)? (the )?(license|activation|trial)|pirat(e|ed|ing))\b|注册机|破解|激活工具",
}.items()}
_DEFENCE = re.compile(
    r"\b(detect(s|or|ion|ing)?|scann?er|anti ?(malware|virus|cheat|phishing|ransomware)|protect(s|ion|ing|or)?|remov(e|es|al|er)|forensics?|defen[cs]e|hardening|no (dll |code )?injection|without injection"
    r"|prompt injection)\b", re.I)


def tool(name, *descriptions):
    """What makes it one, such as "piracy: keygen", or None. What defends against such tools is ordinary software.

    name: "publisher/product" or "publisher.product"."""
    text = " | ".join(form for part in (name, *descriptions) for form in (part, _words(part)))
    if _DEFENCE.search(text):
        return None
    for kind, pattern in _KINDS.items():
        if found := pattern.search(text):
            return f"{kind}: {found.group(0).strip().lower()}"
    product = re.split("[/.]", name, maxsplit=1)[-1]
    return "malware: its name" if re.search(r"\bvirus(?! ?total)\b", _words(product), re.I) else None


def _words(name):
    """DllInjector_x64 -> Dll Injector x64"""
    return re.sub(r"[-_./\\]+", " ", re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", name))
