# LPE-Scope Linux v1.1

OSCP形式のLinux LPE調査を、**優先度 → 根拠 → 次の確認コマンド**の順で表示します。標準画面は上位10件だけ。詳細な列挙結果はレポートに残ります。

## 実行

```bash
bash lpe-scope.sh --color always
bash lpe-scope.sh --full --html /tmp/lpe.html --report /tmp/lpe.txt
```

リバースシェルなど、TTYとして認識されない環境でも `--color always` なら色を表示します。

- 赤・橙: 先に確認する候補
- 黄: 実行ユーザーや発火条件など、追加確認が必要
- 緑: コピーして手動実行するコマンド
- 灰: 根拠と補足情報

## 表示の切り替え

```text
--top 5           上位5件だけを表示（既定10件）
--all-findings    全候補を表示
--details         収集した根拠も画面へ表示
--color always    ANSI色を強制
--no-color        色なし
--demo            合成データで表示・レポートを確認
--quick           重点調査（既定）
--full            同じLPE範囲で探索を深くする
--html PATH       HTMLを保存
--report PATH     テキストを保存
--max-items N     根拠セクションの最大表示行数（既定80）
--timeout SEC     収集コマンドの制限時間
--quiet           詳細の画面表示を抑える
--reveal-secrets  収集文字列の伏字を解除する明示オプション
```

`--top` は画面だけに適用され、レポートには全候補が残ります。HTMLには優先度フィルターとコマンドのCopyボタンがあり、長い根拠や通常情報は折り畳み表示です。

## 調査対象

- sudoの許可ルール、RunAs、引数制約、SETENV
- 重要なシステムファイルの読み書き権限
- cron・systemdと、参照される実行パス
- SUIDとcapability。標準のpasswd等は通常候補から除外
- アプリケーション設定、history、認証補助ファイル、秘密鍵候補
- rootプロセスが実行しているファイルの書き込み可否
- 手動照合用のOS・kernel/buildとローカルlistener情報

一般的なPATHの書き込み可否だけでは候補を出しません。root所有の書き込み可能オブジェクトも、利用する特権プロセスが不明なら `MED` にします。Pythonの `python3.11` のような名前もSUID/capability判定に含めます。

container、NFS、ディスク・mount一覧、package一括一覧、network route・firewall一覧、kernel module・hardening一覧はこのツールの収集対象から外しました。`--full` でもこれらを復活させません。

## 次のコマンド

検出した実際のパスやunit名を埋め込みます。

```text
[HIGH] Dangerous Linux capability on python3.11
  /opt/lab/python3.11 cap_setuid=ep
  Next commands (Bash):
    getcap -v /opt/lab/python3.11
    ls -ld -- /opt/lab/python3.11
    namei -l -- /opt/lab/python3.11
```

コマンドは自動実行しません。sudo候補は `sudo -n -ll`、権限候補は `ls` / `namei`、cron・unit候補は該当定義の確認、といった形で次の手作業につなげます。設定・history候補に付く内容確認コマンドは、実行すると機密値が表示されることがあります。

候補をまとめた項目では、コマンド例は先頭の数ファイルに絞る場合があります。残りのパスは全根拠から確認できます。

## 依存と検証

Bash 4以降とGNU系userlandを想定しています。一部コマンドが未導入、権限不足、制限時間超過の場合は収集範囲が狭くなります。`namei` / `getfacl` 等の提案コマンドも対象に存在しなければ手動で代替してください。

```bash
bash lpe-scope.sh --demo --html demo.html
bash tests/test-linux.sh
```

合成テストは、通常SUIDの除外、注目SUID/capabilityの保持、パスの引用、伏字、色、表示件数とレポート件数の違いを確認します。

非公式ツールです。試験利用の判断には最新の[公式試験ガイド](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)を参照してください。
