"""判定結果を人間向けに整形する。該当文字列は一部を伏せて表示する。"""

from typing import List

from . import detect as d

KIND_LABELS = {
    d.IP: "IPアドレス",
    d.IP6: "IPv6アドレス",
    d.PROMPT_USER: "プロンプトのユーザー名",
    d.PROMPT_HOST: "プロンプトのホスト名",
    d.AT_USER: "user@host のユーザー名",
    d.AT_HOST: "user@host のホスト名",
    d.MAC: "MACアドレス",
    d.EMAIL: "メールアドレス",
    d.SERIAL: "シリアル番号らしき文字列",
    d.USER_PATH: "ユーザー名を含むパス",
    d.HOSTNAME: "ユーザー名を含むホスト名",
}


def _generic(text: str) -> str:
    keep = 2 if len(text) >= 8 else 1
    return text[:keep] + "***"


def mask(kind: str, text: str) -> str:
    """元の値を復元できない程度に伏せる。"""
    if kind == d.IP:
        return text.rsplit(".", 1)[0] + ".***"
    if kind == d.IP6:
        return text.split(":", 1)[0] + ":***"
    if kind == d.EMAIL:
        local, _, domain = text.partition("@")
        return local[:1] + "***@" + domain
    if kind == d.USER_PATH:
        sep = "\\" if "\\" in text else "/"
        head, _, name = text.rpartition(sep)
        return head + sep + name[:1] + "***"
    return _generic(text)


def format_indeterminate(reason: str) -> str:
    return f"判定不能：{reason}\n"


def format_report(findings: List[d.Finding]) -> str:
    if not findings:
        return "OK\n"
    lines = ["NG"]
    for f in findings:
        label = KIND_LABELS.get(f.kind, f.kind)
        conf = "" if f.confidence == d.HIGH else "（確度:低）"
        lines.append(
            f"  [{label}] {f.line}行目 {f.start}-{f.end}列  {mask(f.kind, f.text)}{conf}"
        )
    return "\n".join(lines) + "\n"
