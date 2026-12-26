# LPE-Scope Windows v1.2

OSCP形式のWindows LPE調査を、**優先度 → 根拠 → 次の確認コマンド**の順で表示します。Windows PowerShell 5.1以降で動く単一スクリプトです。

## 実行

```powershell
.\lpe-scope.ps1

.\lpe-scope.ps1 -Mode Full `
  -HtmlReport .\lpe.html `
  -TextReport .\lpe.txt `
  -JsonReport .\lpe.json
```

引数なしで色・優先度順の上位10件・次の確認コマンドを表示します。赤・橙は先に確認、黄は追加条件の確認、緑は次のコマンド、灰は根拠です。リモートシェルでもANSI色が既定ONです。`NO_COLOR` 環境変数を設定している場合は色を抑止します。

## オプション

```text
-Top 5             上位5件を表示（既定10件）
-AllFindings       全候補を表示
-Details           収集した根拠も画面へ表示
-Color Auto|Always|Never（既定Always）
-NoColor           色なし
-Mode Quick|Full   同じLPE範囲で調査を拡張
-HtmlReport PATH   HTMLを保存
-TextReport PATH   テキストを保存
-JsonReport PATH   JSONを保存
-MaxItems N        根拠セクションの最大行数（既定80）
-Quiet             詳細の画面表示を抑える
-Demo              合成データだけで動作
-Version           バージョンを表示
```

画面の `-Top` 制限にかかわらず、レポートには全候補を保存します。HTMLには優先度フィルター、Copyボタン、折り畳みの根拠があります。JSONの各findingには `Commands` 配列が入ります（schema: `lpe-scope-oscp-v2`）。

## 調査対象とノイズ抑制

- current tokenの注目権限
- service objectのCHANGE_CONFIG・ACL変更権限、実行ファイル・親directory・registry ACL
- 停止中・手動起動service、ラッパーが呼ぶスクリプト、登録済みServiceDll
- unquoted service pathと実際の候補ファイル／作成先ACL。先行する既存ファイルも考慮
- scheduled taskのactionとスクリプト。明示されたWorkingDirectoryから相対パスを解決
- HKLM/HKCU双方のAlwaysInstallElevated
- Winlogonのvalue名、unattended/sysprep/web.config、PowerShell history、保存済みWindows logon参照
- OS/build・identity・loopback listenerは補助情報

同一service/taskの所見は1件に統合します。現在のtokenで利用できないグループ、通常のAdministrators権限、inherit-only ACEをallow候補から外します。deny-only groupのdeny ACEは考慮し、denyが重なるACL候補は `MED` に下げます。

属性変更だけ、Deleteだけ、registryのCreateSubKeyだけの権限はコード・設定変更の根拠にしません。未解決の相対taskパスや、現在のユーザー自身が実行するservice/taskだけでも候補を出しません。別の独自service accountや親directoryだけの候補は `MED` にして、実効権限・置換条件・起動条件の確認を残します。

ドライバ・署名、installed software、汎用autorun・machine PATHの一括調査は除外しました。UACが無効、環境変数名がcredential風、local listenerが存在、といった情報だけでもaction候補にはしません。

## 次のコマンド

実際のservice名・task名・パスを埋め込んで表示します。

```powershell
sc.exe qc 'DemoUpdater'
sc.exe sdshow 'DemoUpdater'
Get-Acl -LiteralPath 'C:\Program Files\Demo App' | Format-List Owner,AccessToString
```

scheduled taskでは、該当taskのPrincipalとActionsを確認するコマンドを表示します。token権限では `whoami /priv` と `whoami /groups`、installer policyでは両registry値の確認を表示します。

コマンドは表示のみです。設定・historyの確認コマンドは、手動で実行すると機密値を表示する場合があります。ACL候補もeffective accessの確証ではないため、対象object、実行account、deny、発火条件を合わせて確認してください。

## デモと検証

```powershell
.\lpe-scope.ps1 -Demo -HtmlReport .\demo.html
.\tests\Test-WindowsLpeScope.ps1
```

合成データで、ノイズ除外、allow/deny ACLの扱い、所見の統合、引用符を含むパス、色、HTML/JSON、伏字を検証します。実機scanや昇格の成功をテストしたものではありません。

service DACL、属性だけのACL、停止中service、ServiceDll、ラッパースクリプト、taskの作業ディレクトリ、unquoted pathの探索順、AlwaysInstallElevatedの両側条件も検証しています。自動判定と手動確認の境界は[検出範囲一覧](coverage-ja.md)を参照してください。

スクリプトはlocalの読み取りと指定レポートの保存を行います。service/taskの実行、設定変更、exploit実行、外部通信は行いません。非公式ツールのため、試験利用の判断は最新の[公式試験ガイド](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)に従ってください。
