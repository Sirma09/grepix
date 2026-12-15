"""コマンドライン入口。終了コード：0=OK、1=NG、2=判定不能（入力が空、読めないなど）。"""

import argparse
import sys
from typing import List, Optional

from .detect import judge
from .report import format_indeterminate, format_report


def main(argv: Optional[List[str]] = None, stdin=None, stdout=None, stderr=None) -> int:
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr

    parser = argparse.ArgumentParser(
        prog="grepix",
        description="テキストに個人情報・機器情報が含まれていないか判定する（OK / NG）。",
    )
    parser.add_argument("path", nargs="?", default="-", help="入力テキストファイル。省略または - で標準入力")
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="値",
        help="公開してよい値（完全一致、複数指定可）。検出から除外する",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:  # argparse の異常終了も 2 に揃える
        return 0 if e.code in (0, None) else 2

    try:
        if args.path == "-":
            text = stdin.read()
        else:
            with open(args.path, encoding="utf-8") as fh:  # 読み取りのみ
                text = fh.read()
    except (OSError, UnicodeDecodeError) as e:
        print(f"エラー: 入力を読めません: {type(e).__name__}", file=stderr)
        return 2

    # フェイルセーフ：何も判定できていない入力で OK を出さない
    if not text.strip():
        stdout.write(format_indeterminate("入力が空です"))
        return 2

    findings = judge(text, args.allow)
    stdout.write(format_report(findings))
    return 1 if findings else 0
