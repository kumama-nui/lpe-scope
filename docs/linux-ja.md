# LPE-Scope

OSCPのLinuxローカル権限昇格（LPE）偵察に絞った、読み取り専用のBashツールです。大量の列挙結果を並べるだけでなく、所見を `CRIT / HIGH / MED / LOW` の順に整理し、各項目へ「根拠」と「次に手作業で確認すること」を付けます。

## 特徴

- 単一Bashファイル。対象Linuxへそのまま転送可能
- 標準では高速な `quick` モード、必要に応じて `full` モード
- ターミナルの色付き表示、プレーンテキスト、単一HTMLレポート
- 外部通信なし、exploit実行なし、ファイル変更なし
- `sudo -n -l` を使用するためパスワードプロンプトを出さない
- 認証情報らしい値は既定でマスクし、変数名・ファイルパス・証跡だけを記録
- 標準的なSUIDを一律に脆弱扱いせず、異常配置や危険な実行条件を優先

## 使い方

```bash
chmod +x lpe-scope.sh
./lpe-scope.sh
```

レポートも保存する場合:

```bash
./lpe-scope.sh --full \
  --report /tmp/lpe-scope.txt \
  --html /tmp/lpe-scope.html
```

主なオプション:

```text
--quick               高速な重点スキャン（既定）
--full                より広いファイルシステム/設定ファイル調査
--report FILE         プレーンテキストを保存
--html FILE           自己完結HTMLを保存
--max-items N         証跡ブロックごとの最大表示行数（既定80）
--timeout SEC         各コマンドのタイムアウト（quick 6秒、full 20秒）
--reveal-secrets      検出値をマスクしない（通常は非推奨）
--no-color            ANSI色を無効化
--quiet               画面には優先所見だけを表示
```

## チェック範囲

- 現在ユーザー、グループ、OS、カーネル、architecture、hardening設定
- `sudo` ルール、危険なグループ、PATHの信頼境界
- `/etc/passwd`、`/etc/shadow`、`sudoers`、`ld.so.preload` などの権限
- root所有かつ現在ユーザーが書き込み可能なファイル/ディレクトリ
- cron、systemd timer/unit、root実行パスの書き込み可否
- SUID/SGID、Linux capabilities、異常配置、GTFOBins候補
- shell history、秘密鍵候補、既知のcredential/configファイル名
- `full` モードでは設定内のcredentialらしい代入も検索（既定はパスのみ）
- rootプロセス、コマンドライン上のsecret痕跡、localhost限定サービス
- mount、fstab、block device、NFS export、container socket
- 権限昇格調査で重要になりやすいパッケージのversion

## 読み方

`CRIT` は、root実行経路のファイルを書けるなど、成立条件がかなり揃っている所見です。`HIGH` は強い候補、`MED` は追加条件の確認が必要な候補、`LOW` は文脈を広げる情報です。

自動判定は出発点です。特に次を手動で相関させてください。

1. そのファイルやバイナリを誰が、いつ、どの引数で実行するか
2. 所有者だけでなく、親ディレクトリ・symlink・PATH・import先も書けるか
3. SUID/capability/sudoの権限が実行時に保持されるか
4. kernel exploit候補はdistribution、正確なbuild、architecture、mitigationまで一致するか

## 依存関係と互換性

Bash 4以降とGNU系の一般的なLinux userlandを想定しています。`find`、`stat`、`ps`、`sed`、`awk`、`grep` が基本です。`getcap`、`ss`、`systemctl`、`findmnt`、`lsblk`、`timeout` は存在する場合だけ使います。Debian/Ubuntu、RHEL系、Alpine系のpackage managerを判別します。BusyBox中心の最小構成では、`find -printf` 非対応などにより一部の権限チェックが省略される場合があります。

## 注意

許可された演習環境・試験環境・検証対象だけで使用してください。読み取り専用でも、`sudo -n -l` などの実行は監査ログに残る場合があります。対象のルールとスコープを優先してください。
