# LPEパターンの検出範囲 — v1.3

OSCP形式のローカル権限昇格を対象に、**実行主体・実際の参照先・操作できる権限**を結び付けて候補を出します。引数なしで色・上位10件・次の確認コマンドが有効です。レポートを指定すると全候補を保存します。

範囲の基準はOffSecの[OSCP+ Body of knowledge](https://help.offsec.com/hc/en-us/articles/38543335188756-OSCP-Body-of-knowledge)にあるLinux/Windows privilege escalationです。試験機の構成を予測した一覧ではなく、全経路の検出を保証するものでもありません。

## Linux

| パターン | 自動で確認する根拠 | ノイズ抑制・残る確認 |
|---|---|---|
| sudo / NOPASSWD / SETENV | `sudo -n -l`、RunAs、許可コマンド、保持するloader変数 | 自分自身のRunAs、単独deny、単純なid等は除外。認証が必要なら`sudo -l`を提案。引数制約・実行可能性は手動 |
| 重要ファイルの変更 | passwd/shadow/sudoers/cron等の書込み、親directory経由の置換 | uid 0での書込みを候補にしない。sticky bitを考慮。immutable属性・特殊mount等は手動 |
| root cron / anacron | root行、root spool、定義ファイルと絶対実行パス | 他ユーザーの実行先は除外。書けるシステムcron定義自体は候補 |
| run-parts | root jobから参照されたdirectoryの実行可能な有効名ファイル | 非実行ファイル・標準ルールで無効な名前を除外。独自の`--regex`等は手動 |
| ラッパー／スクリプト | インタープリタの直接のscript引数、絶対パス、literalの`cd`後の`./script` | 拡張子なし・空白を含むパスも扱う。任意のshell式・変数展開・import連鎖は解析しない |
| cron PATH | そのjobより前のPATH定義とinline PATH、実行名の探索順 | ユーザーのPATHだけでは警告しない。保護された実行ファイルより後は除外。相対PATHや動的PATHは手動 |
| wildcard | rootが参照する読み取り可能なscriptで、literalの作業directoryが書込み可能、tar/chown/chmodに裸の`*` | 128 KiB以下・先頭160行。引用した`"*"`、`./*`、`--`で保護したもの、echoは除外。分岐と実際の実行順は手動 |
| systemd | system scopeのservice定義と設定上のroot ExecStart/Pre/Post | Userが非root・DynamicUserの実行先は除外。書けるunit自体は候補。優先されるunit・drop-in・実効User・timer/起動条件は手動 |
| SUID / SGID | root SUIDの有用・非標準binary、shadow/disk/sudo等への非標準SGID | 標準SUID一覧を候補にしない。実行可否・nosuid/noexecを確認。binary自身の動作は手動 |
| capability | setuid/setgid/dac/sys_admin等のeffective/permitted権限 | cap_net_rawのみ、inheritableのみ、nosuid/noexecは除外。binaryの機能と制約を手動確認 |
| 別mountのSUID/capability | `/` とfindmntで得た対応ローカルfilesystem | ext2/3/4、xfs、btrfs、zfs、f2fs、overlay、tmpfs。ネットワーク・特殊filesystemを追加しない。findmntなしでは`/`のみ |
| 設定・履歴・鍵・文書・backup | 既定で具体的な設定値、履歴の認証引数、認証表、private-keyヘッダー、Office/PDF/ZIP/gzip内の記載を上限付きで検索 | 空欄・変数・仮値・sampleを除外。値は出力せず場所・理由・確認コマンドを表示。reader依存と手動範囲は[詳細](credentials-ja.md) |
| rootプロセス | 実行中rootプロセスの書込み可能な実行ファイル、引数のcredential風文字列 | 一般的なlistener、OS/kernel/build、単なるプロセス一覧は補助情報 |

## Windows

| パターン | 自動で確認する根拠 | ノイズ抑制・残る確認 |
|---|---|---|
| token privilege | SeImpersonate、AssignPrimaryToken、Backup/Restore、TakeOwnership、Debug、LoadDriverの存在と状態 | 権限名の存在だけで成功としない。OS build・使えるサービス・対象objectを手動確認 |
| service設定権限 | service DACLのCHANGE_CONFIG、WRITE_DAC、WRITE_OWNER、対応generic rights | 読取り／開始権限だけ、adminだけ、inherit-onlyを除外。denyは条件付き扱い。起動・再起動条件は手動 |
| service binary / script | 実行ファイル、コマンドに明示されたscript、data/control ACL、親directory | 停止中・手動serviceも確認。自分のidentityは除外。独自の別accountはMED。既存fileの置換条件は手動 |
| ServiceDll | registryに登録されたServiceDllとそのfile/parent ACL | 任意DLLの読み込み名や探索順は推測しない。ServiceDllの展開先を確認 |
| service registry | service keyのSetValue・ACL制御 | CreateSubKeyだけは除外。値や起動構成の実効性は手動 |
| unquoted service path | 空白で区切られる実際のexe候補と、そのfileまたは作成先の権限 | 空白があるだけでは警告しない。先行する既存exeで探索を止める。実際の起動条件は手動 |
| scheduled task | 別identityのaction、明示script、WorkingDirectoryから解決できる相対script | 自分のHighest taskや未解決の相対名だけでは候補を出さない。disabled/custom accountはMED。taskの最終解決先・triggerは手動 |
| AlwaysInstallElevated | 現在ユーザーのHKCUとHKLMの両方が1 | 片側だけは除外。設定値の確認コマンドを表示 |
| autologon / setup config | Winlogon DefaultPasswordのvalue名、unattended/sysprep/web.configの内容上の具体値 | Winlogon値は取得しない。file探索は値を出力せず記載箇所を案内。accountとの関係・有効性は手動 |
| 設定・履歴・文書・backup | 既定でPowerShell等の履歴、設定、Office/PDF/ZIP/gzip、平文メールを内容検索 | 空欄・変数・仮値・sampleを除外。同じfileは統合。reader依存と手動範囲は[詳細](credentials-ja.md) |
| 保存ログオン | cmdkeyのDomain logon参照 | 一般的なgeneric browser credentialを候補にしない。再利用可能性は手動 |

Windowsのfile ACLはデータ書込み・追記・ACL制御を対象とし、属性変更だけやDeleteだけでは候補にしません。親directoryだけならMEDです。現在tokenのenabled SIDをallow判定に使い、deny-only SIDのdenyも保持します。ACEの一致はeffective accessの完全な証明ではありません。権限の意味はMicrosoftの[service access rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights)と[FileSystemRights](https://learn.microsoft.com/en-us/dotnet/api/system.security.accesscontrol.filesystemrights)に基づきます。taskの参照項目は[ExecAction](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction)を参照してください。

## 自動判定に含めない部分

- kernelや製品のCVE適用可否。バージョン・buildは収集し、backportや修正状態まで一致したかは手動で照合します。
- 任意のDLL search-order hijack、Python等のimport、動的に生成するscript、任意のSUID binaryの内部動作。設定上の参照先だけでは完全に判定できません。
- systemdのdrop-in/overrideの実効結合、複雑なshell式、読み取り権限のないtask・cron、実行中だけ現れる一時ファイル。
- NFSのno_root_squash、container/group経由、汎用autorun、全ソフト・全driver一覧。これらを試験と無関係とは断定せず、このツールの重点収集から外しています。
- 無制限の全履歴・全backup検索、全registryの機密値検索、credentialの検証、自動昇格。ファイルの重点検索はv1.3から既定で有効です。

コマンド未導入・権限不足・timeoutで未確認部分が残ります。**検出0件を「LPE経路なし」とは扱わず**、補助情報と上記の手動範囲を確認してください。

## 検証方法

`tests/test-linux.sh` と `tests/Test-WindowsLpeScope.ps1` は、実機を列挙せず合成データで正例・負例を確認します。既定色とNO_COLOR、全候補のレポート保存、次のコマンド、grouping、パスの引用、伏字に加えて、上表のcron/PATH/wildcard、mount、service DACL、data ACL、停止service、DLL/script、unquoted探索順、taskの作業directory、installer policyを回帰テストします。Windows PowerShell 5.1での実行を含みます。昇格成功や全環境での網羅性を実証するテストではありません。
