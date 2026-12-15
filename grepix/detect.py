"""段階1：テキストから危険な文字列を検出する。

検出器は種類ごとに独立した関数で、(種類, 範囲, 文字列, 確度) を返す。
範囲は行番号と列（どちらも 1 始まり、列は終端を含む）で保持し、
段階2以降で OCR の文字位置へ対応づけられるようにする。
ネットワーク通信は一切行わない（標準ライブラリの re のみ使用）。
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional

# 種類の識別子
IP = "ip"
IP6 = "ipv6"
AT_USER = "at_user"
AT_HOST = "at_host"
PROMPT_USER = "prompt_user"
PROMPT_HOST = "prompt_host"
MAC = "mac"
EMAIL = "email"
SERIAL = "serial"
USER_PATH = "user_path"
HOSTNAME = "hostname"

# 確度
HIGH = "高"
LOW = "低"


@dataclass(frozen=True)
class Finding:
    kind: str
    line: int  # 1 始まり
    start: int  # 1 始まり（先頭を含む）
    end: int  # 1 始まり（終端を含む）
    text: str
    confidence: str = HIGH


# 検出器は (行の文字列) -> [(開始index, 終了index(含まない), 確度)] を返す。
_Span = tuple


_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)")


def _detect_ip(line: str) -> List[_Span]:
    spans = []
    for m in _IPV4_RE.finditer(line):
        if all(int(g) <= 255 for g in m.groups()):
            spans.append((m.start(), m.end(), HIGH))
    return spans


_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])"
    r"[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}"
    r"(?![0-9A-Fa-f]|[:-][0-9A-Fa-f])"
)


def _detect_mac(line: str) -> List[_Span]:
    return [(m.start(), m.end(), HIGH) for m in _MAC_RE.finditer(line)]


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def _detect_email(line: str) -> List[_Span]:
    return [(m.start(), m.end(), HIGH) for m in _EMAIL_RE.finditer(line)]


# ラベル付きシリアル番号。値は英数字とハイフン（4文字以上、数字を1つ以上含む）
_SERIAL_LABELED_RE = re.compile(
    r"(?:serial(?:\s*(?:number|no\.?|#))?|s/n|シリアル(?:番号|ナンバー)?)"
    r"\s*[:：#=]?\s*"
    r"([A-Za-z0-9][A-Za-z0-9-]{3,})",
    re.IGNORECASE,
)
# ラベルなし：英数字が混在する長めの連続文字列
SERIAL_UNLABELED_MIN_LEN = 12
_SERIAL_UNLABELED_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z0-9]{%d,}(?![A-Za-z0-9])" % SERIAL_UNLABELED_MIN_LEN
)


def _detect_serial_labeled(line: str) -> List[_Span]:
    spans = []
    for m in _SERIAL_LABELED_RE.finditer(line):
        value = m.group(1)
        if any(c.isdigit() for c in value):
            spans.append((m.start(1), m.end(1), HIGH))
    return spans


def _detect_serial_unlabeled(line: str) -> List[_Span]:
    spans = []
    for m in _SERIAL_UNLABELED_RE.finditer(line):
        s = m.group()
        if any(c.isdigit() for c in s) and any(c.isalpha() for c in s):
            spans.append((m.start(), m.end(), LOW))
    return spans


# /Users/<名前>、/home/<名前>、C:\Users\<名前>（直後が区切りか行末）
_UNIX_PATH_RE = re.compile(r"(?<![\w.])/(?:Users|home)/([^/\s:'\"]+)(?=[/\s'\"]|$)")
_WIN_PATH_RE = re.compile(r"(?<![\w])[A-Za-z]:\\Users\\([^\\\s:'\"]+)(?=[\\\s'\"]|$)", re.IGNORECASE)
# 個人名ではない標準の共有フォルダ
_SHARED_NAMES = {"shared"}


def _detect_user_path(line: str) -> List[_Span]:
    spans = []
    for regex in (_UNIX_PATH_RE, _WIN_PATH_RE):
        for m in regex.finditer(line):
            if m.group(1).lower() in _SHARED_NAMES:
                continue
            spans.append((m.start(), m.end(), HIGH))
    return spans


# 機種名を含むホスト名。名前との間のハイフンは有無を問わない
#   user01-MacBook-Pro / TaromanoMacBook-Air / user01-iMac.local / user01-Mac-mini-2.local など
# 機種名だけ（MacBook-Pro, iMac）は製品名の言及と区別できないため対象外。
# 機種名の前に何か付くか、後ろに .local / -数字 が付くものを対象にする。
_MODEL = r"(?:MacBook(?:-(?:Pro|Air))?|iMac(?:-Pro)?|Mac-(?:mini|Studio|Pro))"
_HOSTNAME_RE = re.compile(
    r"(?<![\w-])([\w-]*?)" + _MODEL + r"((?:-\d+)?(?:\.local)?)(?![\w-])",
    re.IGNORECASE,
)


def _detect_hostname(line: str) -> List[_Span]:
    return [
        (m.start(), m.end(), HIGH)
        for m in _HOSTNAME_RE.finditer(line)
        if m.group(1) or m.group(2)
    ]


# ターミナルのプロンプト：ユーザー名@ホスト名 [ディレクトリ] % / $ / #
#   x_test@host-name dir %   x_test@host-name:~/dir$   [x_test@host-name dir]$
# 末尾が % $ # で、その直後が空白か行末のものだけをプロンプトとみなす。
_PROMPT_RE = re.compile(
    r"(?<![\w.%+@-])([A-Za-z0-9_][\w.-]*)@([A-Za-z0-9][\w-]*(?:\.[\w-]+)*)"
    r"(?::\S*?|\s+\S+)?\s*[%$#](?=\s|$)"
)


def _detect_prompt_user(line: str) -> List[_Span]:
    return [(m.start(1), m.end(1), HIGH) for m in _PROMPT_RE.finditer(line)]


def _detect_prompt_host(line: str) -> List[_Span]:
    return [(m.start(2), m.end(2), HIGH) for m in _PROMPT_RE.finditer(line)]


# プロンプト以外の user@host（ssh x_test@host-name など）。
# ホスト名にドットを含むものはメールアドレスとして検出されるので、ここでは対象にしない。
_AT_RE = re.compile(
    r"(?<![\w.%+@-])([A-Za-z0-9_][\w.-]*)@([A-Za-z0-9][\w-]*)(?![\w-]|\.\w)"
)


def _detect_at_user(line: str) -> List[_Span]:
    return [(m.start(1), m.end(1), HIGH) for m in _AT_RE.finditer(line)]


def _detect_at_host(line: str) -> List[_Span]:
    return [(m.start(2), m.end(2), HIGH) for m in _AT_RE.finditer(line)]


# IPv6：候補を切り出し、標準ライブラリ ipaddress で構文を検証する（通信はしない）。
# 時刻（12:30:45）や MAC は検証で落ちる。::ffff:192.0.2.1 のような IPv4 埋め込み形式も対象。
_IPV6_CAND_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f:.]{2,}(?:%[A-Za-z0-9_]+)?")


def _valid_ipv6(addr: str) -> bool:
    if addr.count(":") < 2 or not any(c in "0123456789abcdefABCDEF" for c in addr):
        return False
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        return False
    return True


def _detect_ipv6(line: str) -> List[_Span]:
    spans = []
    for m in _IPV6_CAND_RE.finditer(line):
        addr, pct, zone = m.group(0).partition("%")
        if pct:
            ok = _valid_ipv6(addr)
            end = m.end()
        else:
            while addr and not _valid_ipv6(addr) and addr[-1] in ".:":
                addr = addr[:-1]  # 文末の句読点などを落として再検証
            ok = _valid_ipv6(addr)
            end = m.start() + len(addr)
        if not ok:
            continue
        if end < len(line) and (line[end].isalnum() or line[end] == "_"):
            continue  # 英数字が続くなら別の文字列の一部
        spans.append((m.start(), end, HIGH))
    return spans


# 種類ごとの検出器。互いに独立しており、追加は1行で済む。
_DETECTORS: List[tuple] = [
    (IP, _detect_ip),
    (IP6, _detect_ipv6),
    (MAC, _detect_mac),
    (EMAIL, _detect_email),
    (SERIAL, _detect_serial_labeled),
    (USER_PATH, _detect_user_path),
    (HOSTNAME, _detect_hostname),
    (PROMPT_USER, _detect_prompt_user),
    (PROMPT_HOST, _detect_prompt_host),
    (AT_USER, _detect_at_user),
    (AT_HOST, _detect_at_host),
]
# 同じ箇所を複数の種類で二重に報告しないための優先関係（キーが、値の種類を打ち消す）
_SUPERSEDES = {
    PROMPT_USER: {EMAIL, HOSTNAME, IP, IP6, AT_USER, AT_HOST},
    PROMPT_HOST: {EMAIL, HOSTNAME, IP, IP6, AT_USER, AT_HOST},
    AT_HOST: {HOSTNAME, IP, IP6},
    IP6: {IP},
}
# ラベルなしシリアルは他の検出と重なった場合に捨てるため、別扱いにする
_LOW_DETECTORS: List[tuple] = [(SERIAL, _detect_serial_unlabeled)]


def _overlaps(a_start: int, a_end: int, others: Iterable[tuple]) -> bool:
    return any(a_start < o_end and o_start < a_end for o_start, o_end in others)


def detect_line(line: str, line_no: int = 1) -> List[Finding]:
    raw = []
    for kind, fn in _DETECTORS:
        for start, end, conf in fn(line):
            raw.append((kind, start, end, conf))
    found = [
        (kind, start, end, conf)
        for kind, start, end, conf in raw
        if not any(
            kind in _SUPERSEDES.get(k2, ()) and _overlaps(start, end, [(s2, e2)])
            for k2, s2, e2, _ in raw
        )
    ]
    taken = [(start, end) for _, start, end, _ in found]
    for kind, fn in _LOW_DETECTORS:
        for start, end, conf in fn(line):
            if not _overlaps(start, end, taken):
                found.append((kind, start, end, conf))
    found.sort(key=lambda t: (t[1], t[2]))
    return [
        Finding(kind, line_no, start + 1, end, line[start:end], conf)
        for kind, start, end, conf in found
    ]


def detect(text: str) -> List[Finding]:
    """テキスト全体を検出し、行番号・列の順に並べて返す。"""
    findings: List[Finding] = []
    for i, line in enumerate(text.split("\n"), start=1):
        findings.extend(detect_line(line.rstrip("\r"), i))
    return findings


def judge(text: str, allow: Optional[Iterable[str]] = None) -> List[Finding]:
    """許可リスト（完全一致・大文字小文字を区別しない）を除いた検出結果を返す。

    空リストなら OK、1件でもあれば NG。
    """
    allowed = {a.lower() for a in (allow or [])}
    return [f for f in detect(text) if f.text.lower() not in allowed]
