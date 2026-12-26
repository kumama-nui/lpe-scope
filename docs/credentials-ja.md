# クレデンシャル探索 — v1.4

Linux・Windowsとも、**引数なしで設定・履歴・文書・バックアップの内容検索が有効**です。`--full` / `-Mode Full`は探索量の上限を増やす場合だけ使います。

具体的な値の記載を検出すると、ファイルの場所、行番号または文書／archive内のmember、検出理由、次の確認コマンドを表示します。同じファイルの所見は1件へ統合し、根拠は最大3箇所です。実際に使えるcredentialか、別の権限を持つaccountかは手動で確認するため、優先度はMEDです。

通常textの行番号は元ファイルの行です。文書等の`ExtractedTextLine`は抽出したtext上の位置で、元XMLの行番号やPDFのページ番号とは異なります。

```text
[MED] Credential content: settings.config.bak
  Path=C:\Lab Backups\settings.config.bak
  Location=text:42; Match=literal credential assignment; Value=<redacted>
  Next commands (PowerShell):
    & 'C:\Tools\lpe-scope.ps1' -InspectFile 'C:\Lab Backups\settings.config.bak' -Member 'text' -Line 42
```

## 検出する記載

- password/passwd/pwd、DB password、secret/token/API key等の具体値、PHP defineや配列の設定、XMLのkey/valueやPassword/Value。
- connection stringや認証情報を含むURI。
- mysql/sshpass/curl等の認証引数、Windowsのnet use履歴、平文からのConvertTo-SecureString入力。
- `.netrc`、`.pgpass`、username/password列を持つCSV表、秘密鍵のヘッダー。
- 文書や平文メールの`Temporary password:`等。ラベルと値が次行に分かれた短い記載も確認します。

ファイル内の値を使ったログイン・照合は行いません。具体値に見えても、失効した値や別形式の保存値である可能性があります。

## 形式とreader

| 形式 | Linux | Windows |
|---|---|---|
| config、script、history、txt/md/csv、平文eml/mbox、bak/old/save/backup | Python 3、なければawk/od。設定・履歴の認証引数・接続文字列・CSV・BOM付きUTF-16も確認 | .NETで内容確認。UTF-8とBOM付きUTF-16を扱う |
| DOCX / XLSX / PPTX / ODT / ODS | Python 3の標準library、なければ既存のInfo-ZIP `unzip`とawkで本文を読む | .NETでZIP/XMLの本文を読む。Office本体・Pythonは不要 |
| ZIP backup | Python 3、なければ既存の`unzip`。対象拡張子の小さいmemberを読み、UTF-16も扱う | .NETで対象memberを読む |
| gzipで圧縮された平文backup | Python 3、なければ既存の`gzip`。UTF-16も扱い、上限まで読む | .NETで上限まで読む |
| PDF | `pdftotext`があれば先頭20ページ。なければPython標準library、またはawk＋既存Perlの`IO::Uncompress::Inflate`。Perlもなければ非圧縮streamのみ | `pdftotext.exe`があれば先頭20ページ。なければ.NETによる簡易読取り |
| 旧DOC/XLS、KDBX等、未対応・読取り不能文書 | 内容未確認。認証情報に関係しそうな名前なら手動確認候補 | 同左 |

readerは自動取得しません。スキャンPDFのOCR、メールのMIME添付／転送encodingの完全解析、TAR/7z/RAR、再帰archive、暗号化された保存領域の解読は含みません。Officeは本文XMLのtextを対象とし、埋込みobject・macro・任意の表レイアウトまでは解析しません。XLSXは共有文字列とsheetの行を組み合わせて確認します。

簡易PDF readerは、text描画用のliteral/hex文字列、分割文字列、escape、単一Flate圧縮を対象にします。独自font/CMap、object stream、画像や複雑な配置は完全には読めません。`PDF simple text (partial)`と表示し、読めた範囲だけを根拠にします。暗号化PDFは読みません。未検出の場合も内容全体を確認済みとは扱わず、認証情報に関連する名前なら既存の手動確認グループへまとめます。

確認コマンドは同じスクリプトの`--inspect-file` / `-InspectFile`を使用します。指定箇所の前2行・後4行までを表示し、LPEスキャンは開始しません。これらの引数は表示された確認コマンド専用で、通常のスキャンは引数なしのままです。スクリプトを移動した場合は確認コマンドのスクリプトパスも更新してください。

## 探索する場所

Linuxは現在のHOME、`/home`、`/root`、`/opt`、`/srv`、`/var/www`、`/var/backups`、`/etc`の読み取り可能な対象ファイルを確認します。symlinkを追わず、各rootから別filesystemへは降りません。`findmnt`があれば既知のnetwork filesystemのrootを外します。

WindowsはUsers、ProgramData、IIS/XAMPP/WAMP等のapplication directory、scripts/tools/backup/backups、既知のunattended/sysprepファイル、各profileの既知のPSReadLine履歴を確認します。加えて、service/taskが実際に参照したWindows directory外のapplication directoryを最大30か所追加します。固定local driveの範囲で、UNC・reparse pointは追いません。

## ノイズを抑える条件

- 空欄、変数参照、明らかな仮値、説明文の典型語を除外します。`Pa$$word`のような実値中の記号は一律に捨てません。
- example/sample/template/test/specと分かる名前、node_modules/vendor/cache等を除外します。WindowsのAppData全体は走査せず、履歴の既知パスを個別に確認します。
- 一般的なhistoryやconfigが存在するだけでは候補を出しません。
- 内容を読めなかった全PDFを警告することはせず、onboarding・credential・password等の名前に絞り、手動確認は1項目・最大3ファイル分の根拠とコマンドへまとめます。
- secretの値や周辺原文はレポートへ保存しません。確認コマンドを手動実行すると、その内容が表示されます。

この選別は網羅性と交換条件になります。サンプル名のファイルに実credentialが入っている場合や、独自encoding・任意の文面・対象外directoryは取りこぼすことがあります。

## 上限と未確認部分

既定は600ファイル、累積入力予算32 MiB、深さ6、内容探索の時間予算20秒です。Fullでは2000ファイル、128 MiB、深さ9、60秒です。入力予算は各ファイルのサイズを最大1 MiBとして加算する目安で、archive展開後の総byte数とは異なります。Python/.NET readerではdirectory数・1directoryの項目数も制限し、Linux native readerではfindの実行時間と深さを制限します。時間はファイル処理の境界等で確認するため、OSのI/O待ちを含む厳密な実行時間保証ではありません。

1ファイル8 MiBまで、平文の検索範囲はLinuxで先頭1 MiB、Windowsで先頭約100万文字です。ZIP/Officeは対象memberを最大24件、1 member 1 MiB、合計4 MiBまで読みます。PDF converterは4秒と出力上限を設けます。gzipの中身を無制限に読み続けたり、ファイルを展開したりはしません。

PythonがないLinuxでも同じファイル数・入力・深さ・時間予算を使います。既存のunzip/gzip/Perlがない場合、そのutilityに依存する形式だけが未確認になります。PDFの簡易読取りは最大32 stream、1 stream 1 MiB、合計4 MiBを目安に制限し、完全なページ解析は行いません。native readerの最小構成ではUnicodeやXMLの表現に追加の制限があり、特にPDF内のUTF-16はASCII範囲が中心です。

画面の`Credential hunt`行とレポートのcoverage欄に、確認数・検出数・reader不足や上限到達を記録します。Windows JSONでは`CredentialHunt`からも確認できます。候補0件でも、内容未確認部分や対象外形式が残ることがあります。

## 検証と参照

テストは合成データだけを使います。共通matcherの正例・負例、Office/ZIP/gzip、UTF-16、PDF読取り、壊れたmember、XML宣言、サイズ上限、引用符を含むパス、秘密値が出力されないことを確認します。Windows PowerShell 5.1と7で実行します。LinuxはPATHからPython・pdftotext・Perl・iconvを外す組合せを試し、生成された確認コマンドも実行します。PDFの圧縮・分割文字列・escape・hex・暗号化／未対応／破損・展開サイズ上限は両OS共通の自作fixtureで検証します。

OSCPの情報収集・ローカルの機密情報探索との対応は[OffSec Body of knowledge](https://help.offsec.com/hc/en-us/articles/38543335188756-OSCP-Body-of-knowledge)を参照してください。PDFのtext出力とページ制限は[pdftotextの仕様](https://manpages.debian.org/bookworm/poppler-utils/pdftotext.1.en.html)、ZIPの展開後サイズは[ZipArchiveEntry.Length](https://learn.microsoft.com/en-us/dotnet/api/system.io.compression.ziparchiveentry.length)を使用します。
