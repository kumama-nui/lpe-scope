# LPE-Scope Windows

OSCP形式のWindowsローカル権限昇格（LPE）練習に絞った、読み取り専用のPowerShell偵察ツールです。列挙結果を並べるだけでなく、優先候補を `CRIT / HIGH / MED / LOW` に整理し、それぞれへ「根拠」と「次に手作業で確認すること」を付けます。

単一ファイル `windows/lpe-scope.ps1` だけで動作し、追加moduleは不要です。Windows PowerShell 5.1以降を想定しています。

## 基本的な使い方

quickモード（既定）:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\lpe-scope.ps1
```

fullモードと3形式のレポート:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\lpe-scope.ps1 `
  -Mode Full `
  -TextReport .\lpe-scope.txt `
  -HtmlReport .\lpe-scope.html `
  -JsonReport .\lpe-scope.json
```

PowerShellの現在sessionから直接実行する場合:

```powershell
.\lpe-scope.ps1 -Mode Quick -HtmlReport .\lpe-scope.html
```

## 主なoption

```text
-Mode Quick|Full   Quickは重点調査、Fullはdriver・software等を拡張
-TextReport PATH   プレーンテキストを保存
-HtmlReport PATH   自己完結HTMLを保存
-JsonReport PATH   構造化JSONを保存
-MaxItems N        証跡sectionごとの最大行数（既定80、10～1000）
-NoColor           console色を無効化
-Quiet             収集中の証跡表示を抑え、最後のaction queueを中心に表示
-Demo              実機情報を読まず、合成データで表示とレポートを確認
-Version           versionを表示
```

## チェック範囲

### systemとtoken

- Windowsのedition、version、build、architecture
- 現在identity、SID、group SID、integrity level、管理者tokenかどうか
- `SeImpersonatePrivilege`、`SeAssignPrimaryTokenPrivilege`、`SeBackupPrivilege` などの注目権限

権限が存在するだけで成立扱いにはしません。到達可能なserviceや対象objectとの相関確認を次の手順として表示します。

### policy

- UAC関連値
- HKLMとHKCU双方の `AlwaysInstallElevated`

両方のpolicy値が有効な場合のみ強い候補として扱います。MSIの生成や実行はしません。

### service

- LocalSystem、LocalService、NetworkServiceで動くserviceの実行path
- executableと親directoryのACL signal
- unquoted service pathの候補path
- fullモードでは一部service registry keyのACL signal

serviceの開始・停止・再起動や設定変更は行いません。

### scheduled task

- SYSTEMまたはhighest run levelのtask action
- actionが参照するscript/executableと親directoryのACL signal
- 相対pathまたは解決できないaction

taskの実行や変更は行いません。標準のMicrosoft taskはquickモードでnoiseを抑えます。

### autorunとPATH

- machine scopeの `Run` / `RunOnce` はvalue名だけを記録
- common Startup folderのfile名とACL signal
- machine/user PATHと、machine PATH directoryのACL signal
- 存在しないmachine PATH entryと最寄りの既存親directory

候補directoryへ試験fileを作るwrite testは行いません。

### credential clue

- Winlogonの注目value名（value dataは読み取らない）
- unattended-installation fileのpath・size・owner（内容は読まない）
- PowerShell historyのpath・size（内容は読まない）
- `cmdkey /list` のtarget/type/user参照
- credentialらしい環境変数の**名前だけ**

取得した文字列は保存前にもredactionをかけます。credentialの値や候補fileの内容はレポートへ含めません。

### その他

- driverの登録情報。fullモードではfile version、署名、ACL signal
- loopback限定listen portとprocess名
- fullモードではuninstall registryからinstalled software metadata

`Win32_Product` はquery自体が製品整合性checkを誘発し得るため使用しません。

## 結果の読み方

冒頭の `ACTION QUEUE` から順に確認し、その後の `EVIDENCE NOTEBOOK` で周辺情報を確認します。

ACLの判定はeffective accessの証明ではありません。表示されたallow ACEに加え、少なくとも次を手作業で確認してください。

1. deny ACE、inheritance、owner、integrity level
2. 実行時の正確なservice/task identity
3. privileged consumerが同じobjectを実際に読むか
4. pathのquote、search order、working directory、environment展開
5. trigger条件と、自分にそのtriggerを起こす権限があるか

## 安全性

liveモードはlocalの読み取り専用queryだけを行います。

- 外部通信なし
- exploit・payload実行なし
- service/task/installer/device/IPCのtriggerなし
- registry・ACL・policy・設定変更なし
- 候補directoryへのfile作成なし
- credential値と候補file内容の収集なし

指定したreport pathだけは出力のため作成・上書きします。読み取りqueryでもPowerShell logging、process creation、object access等の監査記録に残る可能性があります。

## offline demo

対象hostをscanせず、UI・HTML・JSON・redactionを確認できます。

```powershell
.\lpe-scope.ps1 -Demo `
  -TextReport .\demo.txt `
  -HtmlReport .\demo.html `
  -JsonReport .\demo.json
```

demoに含まれるcredential風の合成文字列は `<redacted>` へ置換されます。

## 注意

許可された演習環境・検証対象だけで使用してください。このrepositoryは非公式で、OffSecが試験利用を承認したものではありません。試験規則は変わるため、受験前に必ず最新の [OSCP+ Exam Guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide) を確認してください。
