# grepix

grepix checks text for personal or device information (IP addresses, e-mail addresses, MAC addresses, user names, host names, serial numbers) and answers **OK** or **NG**. When it answers NG, it shows what it found and where.

## Why

Screenshots and pasted terminal output often leak things you didn't mean to share: an IP address in a command, your user name in a path, your Mac's host name in a prompt, a serial number in a settings screen. grepix is a last check before you publish a screenshot or text, so that kind of accidental exposure gets caught first.

Right now grepix only checks **text**. Images are not supported yet (see [What it can't do yet](#what-it-cant-do-yet)).

## Usage

Requires Python 3. It uses only the standard library and has nothing to install. Run it from the repository root.

```sh
# From the clipboard (macOS)
pbpaste | python3 -m grepix

# From a file
python3 -m grepix notes.txt

# From standard input (omit the path, or pass "-")
cat notes.txt | python3 -m grepix -
```

grepix only reads its input. It never modifies the input file.

### `--allow`

Use `--allow` for values you know are safe to publish. It takes an exact match (case-insensitive), and you can repeat it.

```sh
pbpaste | python3 -m grepix --allow 192.0.2.10 --allow user01@example.com
```

The allow list is **empty by default**. Even reserved documentation addresses such as `192.0.2.10` are reported unless you allow them.

An allow entry is compared with the whole detected string. For a `user@host` finding, the user name and the host name are detected separately, so allow each one on its own.

## Results and exit codes

| Result | Exit code | Meaning |
|---|---|---|
| `OK` | 0 | Nothing detected |
| `NG` | 1 | One or more detections |
| Indeterminate (判定不能) | 2 | grepix could not judge: empty or whitespace-only input, unreadable input (missing file, invalid UTF-8), or invalid arguments |

An empty input is never reported as OK, because "nothing was checked" is not the same as "nothing was found". Treat only exit code 0 as safe to publish.

Example (all values are fictional):

```
$ printf 'ssh to 192.0.2.10\nmail user01@example.com\n' | python3 -m grepix
NG
  [IPアドレス] 1行目 8-17列  192.0.2.***
  [メールアドレス] 2行目 6-23列  u***@example.com
$ echo $?
1
```

Each NG line shows the kind of finding, the line number and column range (both 1-based), and the matched text. **The matched text is partly masked** so the report itself doesn't re-leak the value through your screen or terminal log (for example, the last octet of an IPv4 address and everything after the first character of an e-mail local part are hidden). Low-confidence findings are marked `（確度:低）`.

If the input is empty:

```
$ printf '  \n' | python3 -m grepix
判定不能：入力が空です
$ echo $?
2
```

Unreadable input prints an error on standard error and exits with 2.

Report messages are currently in Japanese only.

## What it can detect

- IPv4 addresses (each number checked to be 0–255)
- IPv6 addresses (syntax checked; times and MAC addresses are not mistaken for them; zone IDs such as `%en0` and IPv4-embedded forms are included)
- MAC addresses (`:` or `-` separated)
- E-mail addresses
- Serial numbers
  - labeled: a value right after a label such as `Serial`, `S/N` or `シリアル`
  - unlabeled: a run of 12 or more letters and digits that contains both. This one is reported with low confidence and often false-alarms.
- Paths containing a user name: `/Users/<name>/`, `/home/<name>/`, `C:\Users\<name>\`
- `user@host` outside a prompt, for example `ssh user01@example-host` (user and host are reported separately; a host containing a dot is reported as an e-mail address)
- Host names that include a Mac model name, such as `user01-MacBook-Pro.local`. A bare model name like `MacBook-Pro` or `iMac` is not reported, because it can't be told apart from a product mention.
- User and host names in a terminal prompt, such as `user01@example-host dir %`

## What it can't do yet

- **Images.** Screenshots can't be checked directly yet. OCR is planned as the next stage and will feed the recognized text into the same detectors.
- **Blacking out** the matched areas. This is planned for a later stage. It will use opaque black fill only, never blur or mosaic.
- **Automatic cropping.** Also a later stage.
- Anything beyond the kinds listed above. Detection is pattern-based, so personal information in an unexpected form can be missed.

Each later stage needs confirmation before work on it starts.

## Principles

- **Local only.** Everything runs on your Mac. Nothing is sent over the network, and no external API or cloud OCR is used.
- **Prefer false alarms over misses.** When in doubt, grepix says NG. A needless NG costs a quick look. A missed leak costs far more.
- **Two answers, with a reason.** The result is OK or NG, and NG always says what was found and where. The only third outcome is "indeterminate", which is never OK.

## Tests

```sh
python3 -m unittest
```

All test data uses fictional values from reserved ranges (RFC 5737, RFC 3849, RFC 7042, `example.com`).

For the design details, see [docs/design.md](docs/design.md).

---

## 日本語の要約

grepix は、公開前のスクリーンショットやテキストに、個人情報・機器情報（IP、メール、MACアドレス、ユーザー名、ホスト名、シリアル番号など）が写り込んでいないかを判定するツールです。結果は OK か NG で、NG のときは種類と場所（行・列）を示します。該当文字列は一部を伏せて表示します。

- 使い方：`pbpaste | python3 -m grepix`、`python3 -m grepix ファイル`、`--allow 値`（完全一致で除外。既定は空）
- 終了コード：OK=0 / NG=1 / 判定不能=2（空入力、読めない入力、不正な引数）。0 のときだけ公開してよいと判断できます
- 現状はテキストのみ対応。画像は未対応で、OCR は次の段階、黒塗り・自動トリミングはその後です（着手前に確認します）
- 方針：すべて Mac の中で処理して外部に送信しない。見逃しより誤検知を選ぶ。隠す処理は不透明な黒塗りだけ
