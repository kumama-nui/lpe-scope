# LPE-Scope Linux v1.4

OSCP形式のLinux LPE調査を、**優先度 → 根拠 → 次の確認コマンド**の順で表示します。標準画面は上位10件だけ。詳細な列挙結果はレポートに残ります。

## 実行

```bash
bash lpe-scope.sh
bash lpe-scope.sh --full --html /tmp/lpe.html --report /tmp/lpe.txt
```

引数なしで色・上位10件・次の確認コマンドを表示します。リバースシェルなど、TTYとして認識されない環境でも色は既定ONです。既存の `NO_COLOR` 環境変数を設定している場合は色を抑止します。

**クレデンシャル探索も引数なしで有効です。** 設定・履歴・文書・バックアップの内容を上限付きで確認し、具体的な値の記載を検出したファイルだけを候補にします。場所・行／archive内のmember・検出理由・確認コマンドを表示し、秘密値は保存しません。[形式・探索先・制限の一覧](credentials-ja.md)

- 赤・橙: 先に確認する候補
- 黄: 実行ユーザーや発火条件など、追加確認が必要
- 緑: コピーして手動実行するコマンド
- 灰: 根拠と補足情報

## 表示の切り替え

```text
--top 5           上位5件だけを表示（既定10件）
--all-findings    全候補を表示
--details         収集した根拠も画面へ表示
--color MODE      色を上書き（always / auto / never、既定always）
--no-color        色なし
--demo            合成データで表示・レポートを確認
--quick           重点調査（既定）
--full            同じLPE範囲で探索を深くする
--html PATH       HTMLを保存
--report PATH     テキストを保存
--max-items N     根拠セクションの最大表示行数（既定80）
--timeout SEC     収集コマンドの制限時間
--quiet           詳細の画面表示を抑える
--reveal-secrets  旧来のprocess文字列の伏字を解除（新しいfile探索の値は出力しない）
```

`--top` は画面だけに適用され、レポートには全候補が残ります。HTMLには優先度フィルターとコマンドのCopyボタンがあり、長い根拠や通常情報は折り畳み表示です。

## 調査対象

- sudoの許可ルール、RunAs、引数制約、SETENV
- 重要なシステムファイルの読み書き権限
- rootのcron・anacron・run-parts、インタープリタ経由のスクリプト、明示された作業ディレクトリ、job自身のPATH
- systemdの設定上のroot実行パス。実効設定やdrop-inは確認コマンドと合わせて手動確認
- ファイル本体と、親ディレクトリによる作成・置換の可能性。sticky bitも考慮
- root jobの読み取り可能な短いスクリプトで、書込み可能な作業ディレクトリに対する未保護のwildcard
- SUID・SGID・capability。標準のpasswd等、nosuid/noexec、inheritableのみのcapabilityを通常候補から除外
- 設定・history・認証補助ファイル・秘密鍵候補、文書、ZIP/gzipと平文バックアップの内容
- rootプロセスが実行しているファイルの書き込み可否
- 手動照合用のOS・kernel/buildとローカルlistener情報

一般的なユーザーPATHや他ユーザーのcron実行先だけでは候補を出しません。rootのjobが使うPATHでも、保護された実行ファイルより後のエントリは警告しません。同じjob artifactは統合します。root所有の書き込み可能オブジェクトも、利用する特権プロセスが不明なら `MED` にします。

SUID/capabilityは `/` に加え、`findmnt` で確認できた対応するローカルファイルシステム上も探索します。NFS等のネットワークmountやnosuid/noexecの別mountは追加しません。探索はコマンドごとの制限時間内なので、巨大なファイルシステムや権限不足では未確認部分が残ります。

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

Python 3があればisolated modeで標準libraryを使います。なければawk/odで設定・履歴・接続文字列・UTF-16を確認し、既存のunzip/gzipでOffice・ZIP・gzipも読みます。PDFはpdftotextを優先し、なければ簡易readerへ自動で切り替えます。圧縮PDFのnative処理には既存PerlのInflate moduleを使い、それもなければ非圧縮streamを対象にします。追加インストールは行いません。確認コマンドは同じスクリプトで該当箇所だけを表示します。`--full`は探索量の上限を増やすもので、探索を有効化するためには不要です。詳細は[credential探索の範囲と制限](credentials-ja.md)を参照してください。

```bash
bash lpe-scope.sh --demo --html demo.html
bash tests/test-linux.sh
```

合成テストは、通常SUIDの除外、注目SUID/capabilityの保持、パスの引用、伏字、色、表示件数とレポート件数の違いを確認します。

root cronの抽出、run-partsの実行対象名、拡張子のないスクリプト、jobごとのPATH、sticky bit、wildcardの引用・`--`、sudoのRunAs、別mountも正例・負例で検証しています。自動判定と手動確認の境界は[検出範囲一覧](coverage-ja.md)を参照してください。

非公式ツールです。試験利用の判断には最新の[公式試験ガイド](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)を参照してください。
