#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
test_dir=$(mktemp -d -t lpe-scope-readers.XXXXXXXX)
trap 'rm -rf -- "$test_dir"' EXIT
export TMPDIR="$test_dir"
source <(sed '/^banner$/,$d' "$repo/linux/lpe-scope.sh")
SELF_PATH=$repo/linux/lpe-scope.sh
python3 - "$repo/tests/pdf-cases.json" "$test_dir" <<'PY'
import base64,gzip,json,os,sys,zipfile
root=sys.argv[2]; os.mkdir(root+'/pdfs')
for case in json.load(open(sys.argv[1])):
    open(root+'/pdfs/'+case['name'],'wb').write(base64.b64decode(case['base64']))
os.mkdir(root+'/documents')
with zipfile.ZipFile(root+'/documents/onboarding.docx','w',compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr('word/document.xml','<document><p>Password: LabOnly_Office42!</p></document>')
with zipfile.ZipFile(root+'/documents/backup.zip','w',compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr('settings.ini','password=LabOnly_ZipUtf1642!'.encode('utf-16'))
    z.writestr('binary.cfg',b'\0password=LabOnly_Binary42!')
    z.writestr('sample.cfg','password=LabOnly_Sample42!')
with gzip.open(root+'/documents/settings.gz','wb') as f:
    f.write('password=LabOnly_GzipUtf1642!'.encode('utf-16'))
open(root+'/documents/config.ini','w',encoding='utf-16').write('password=LabOnly_Utf1642!')
PY
# Real PATH isolation: readers cannot discover Python, pdftotext, Perl or iconv here.
mkdir "$test_dir/native-bin" "$test_dir/python-bin" "$test_dir/perl-bin"
for utility in bash awk cat date env find grep head mktemp od rm sed stat timeout tr unzip gzip; do
    target=$(command -v "$utility" || true)
    [[ -z $target ]] || ln -s "$target" "$test_dir/native-bin/$utility"
done
ln -s "$(command -v python3)" "$test_dir/python-bin/python3"
if command -v perl >/dev/null; then ln -s "$(command -v perl)" "$test_dir/perl-bin/perl"; fi
saved_path=$PATH
PATH="$test_dir/python-bin:$test_dir/native-bin" credential_python_scan "$test_dir/pdfs" >"$test_dir/python"
PATH="$test_dir/perl-bin:$test_dir/native-bin" credential_fallback_scan "$test_dir/pdfs" >"$test_dir/perl"
PATH="$test_dir/native-bin" credential_fallback_scan "$test_dir/pdfs" >"$test_dir/minimal"
PATH="$test_dir/native-bin" credential_fallback_scan "$test_dir/documents" >"$test_dir/documents-result"
python3 - "$repo/tests/pdf-cases.json" "$test_dir" <<'PY'
import json,os,sys
cases=json.load(open(sys.argv[1])); root=sys.argv[2]
for reader in ['python','perl','minimal']:
    report=open(root+'/'+reader).read()
    for case in cases:
        expected=case['hit'] and not(reader=='minimal' and case.get('compressed'))
        if reader=='perl' and not os.path.exists(root+'/perl-bin/perl') and case.get('compressed'): expected=False
        matched='MATCH\t'+root+'/pdfs/'+case['name']+'\t' in report
        assert matched==expected, (reader,case['name'],report)
    assert 'LabOnly_' not in report
report=open(root+'/documents-result').read()
for name in ['onboarding.docx','backup.zip','settings.gz','config.ini']:
    assert 'MATCH\t'+root+'/documents/'+name+'\t' in report, 'Missing native document '+name+'\n'+report
assert 'binary.cfg' not in report and 'sample.cfg' not in report and 'LabOnly_' not in report
PY
# Exercise emitted commands with the same missing tools and verify no live collectors run.
for reader in python perl minimal documents-result; do
    while IFS=$'\t' read -r kind path member line reason; do
        [[ $kind == MATCH ]] || continue
        command=$(credential_check_commands "$path" "$member" "$line")
        case "$reader" in
            python) PATH="$test_dir/python-bin:$test_dir/native-bin" bash -c "$command" >"$test_dir/excerpt" ;;
            perl) PATH="$test_dir/perl-bin:$test_dir/native-bin" bash -c "$command" >"$test_dir/excerpt" ;;
            minimal|documents-result) PATH="$test_dir/native-bin" bash -c "$command" >"$test_dir/excerpt" ;;
        esac
        grep -q 'LabOnly_' "$test_dir/excerpt"
        ! grep -qE 'LPE-SCOPE|Completed in' "$test_dir/excerpt"
    done <"$test_dir/$reader"
done
printf 'Linux missing-tool PDF readers, limits, protected/unsupported files and executable confirmation commands: PASS\n'
