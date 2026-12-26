#!/usr/bin/env bash
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
test_dir=$(mktemp -d -t lpe-scope-credentials.XXXXXXXX)
trap 'rm -rf -- "$test_dir"' EXIT
export TMPDIR="$test_dir"
source <(sed '/^banner$/,$d' "$repo/linux/lpe-scope.sh")
python3 - "$repo/tests/credential-cases.json" "$test_dir" <<'PY'
import gzip,json,os,sys,zipfile
cases=json.load(open(sys.argv[1])); root=sys.argv[2]
for index,case in enumerate(cases):
    directory=os.path.join(root, 'positive' if case['hit'] else 'negative', str(index))
    os.makedirs(directory, exist_ok=True)
    open(os.path.join(directory,case['name']),'w',encoding='utf-8').write(case['text'])
docs=os.path.join(root,'documents'); os.mkdir(docs)
with zipfile.ZipFile(os.path.join(docs,'onboarding.docx'),'w') as z:
    z.writestr('word/document.xml','<w:document xmlns:w="urn:test"><w:body><w:p><w:r><w:t>Temporary pass</w:t></w:r><w:r><w:t>word: LabOnly_Doc42!</w:t></w:r></w:p></w:body></w:document>')
with zipfile.ZipFile(os.path.join(docs,'accounts.xlsx'),'w') as z:
    z.writestr('xl/sharedStrings.xml','<sst xmlns="urn:test"><si><t>username</t></si><si><t>password</t></si><si><t>svc</t></si><si><t>LabOnly_Sheet42!</t></si></sst>')
    z.writestr('xl/worksheets/sheet1.xml','<worksheet xmlns="urn:test"><sheetData><row><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row><c r="A2" t="s"><v>2</v></c><c r="B2" t="s"><v>3</v></c></row></sheetData></worksheet>')
with zipfile.ZipFile(os.path.join(docs,'config-backup.zip'),'w') as z:
    z.writestr('a-binary.cfg', b'\0\1\2\3')
    z.writestr('app/config.ini', 'password=LabOnly_Zip42!')
    z.writestr('../do-not-extract.txt', 'password=LabOnly_Traversal42!')
with gzip.open(os.path.join(docs,'config.bak.gz'),'wb') as g:
    g.write(b'password=LabOnly_Gzip42!')
open(os.path.join(docs,'utf16.config'),'w',encoding='utf-16').write('password=LabOnly_Utf1642!')
with zipfile.ZipFile(os.path.join(docs,'ordinary.docx'),'w') as z:
    z.writestr('word/document.xml','<document><p>Meeting minutes: nothing sensitive.</p></document>')
with zipfile.ZipFile(os.path.join(docs,'onboarding-xxe.docx'),'w') as z:
    z.writestr('word/document.xml','<!DOCTYPE doc [<!ENTITY external SYSTEM "file:///DO_NOT_READ">]><doc><p>&external;</p></doc>')
with zipfile.ZipFile(os.path.join(docs,'huge.zip'),'w',compression=zipfile.ZIP_DEFLATED) as z:
    z.writestr('huge.cfg', 'x'*1100000 + '\npassword=LabOnly_OverLimit42!')
# A minimal original PDF; no external file is downloaded.
text='BT /F1 12 Tf 50 100 Td (Password: LabOnly_Pdf42!) Tj ET'
objects=['<< /Type /Catalog /Pages 2 0 R >>','<< /Type /Pages /Kids [3 0 R] /Count 1 >>','<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>','<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',f'<< /Length {len(text)} >>\nstream\n{text}\nendstream']
pdf=b'%PDF-1.4\n'; offsets=[0]
for i,obj in enumerate(objects,1):
    offsets.append(len(pdf)); pdf+=f'{i} 0 obj\n{obj}\nendobj\n'.encode()
xref=len(pdf); pdf+=f'xref\n0 {len(offsets)}\n0000000000 65535 f \n'.encode()
pdf+=b''.join(f'{n:010d} 00000 n \n'.encode() for n in offsets[1:])
pdf+=f'trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode()
open(os.path.join(docs,'onboarding.pdf'),'wb').write(pdf)
skip=os.path.join(root,'excluded'); os.mkdir(skip); os.mkdir(os.path.join(skip,'node_modules'))
open(os.path.join(skip,'sample.cfg'),'w').write('password=LabOnly_Sample42!')
open(os.path.join(skip,'node_modules','config.ini'),'w').write('password=LabOnly_Dependency42!')
os.symlink(os.path.join(root,'positive'),os.path.join(skip,'linked'))
hostile=os.path.join(docs,"odd ' $(touch NEVER_EXECUTED).ini")
open(hostile,'w').write('password=LabOnly_Quoted42!')
# Isolated Python must ignore attacker-controlled modules in the working directory.
open(os.path.join(root,'csv.py'),'w').write('raise RuntimeError("UNTRUSTED_MODULE_EXECUTED")')
PY
(cd "$test_dir" && credential_python_scan "$test_dir/positive") >"$test_dir/positive-results"
credential_python_scan "$test_dir/negative" "$test_dir/excluded" >"$test_dir/negative-results"
credential_python_scan "$test_dir/documents" >"$test_dir/document-results"
python3 - "$repo/tests/credential-cases.json" "$test_dir" <<'PY'
import json,os,sys
root=sys.argv[2]; cases=json.load(open(sys.argv[1]))
positive=open(root+'/positive-results').read(); negative=open(root+'/negative-results').read(); docs=open(root+'/document-results').read()
for i,case in enumerate(cases):
    if case['hit']:
        path=os.path.join(root,'positive',str(i),case['name'])
        assert 'MATCH\t'+path+'\t' in positive, 'Missed '+case['name']
assert 'MATCH\t' not in negative, negative
for name in ['onboarding.docx','accounts.xlsx','config-backup.zip','config.bak.gz','utf16.config']:
    assert 'MATCH\t'+os.path.join(root,'documents',name)+'\t' in docs, 'Missed document '+name
assert 'ordinary.docx' not in docs and 'do-not-extract' not in docs
assert 'MANUAL\t'+os.path.join(root,'documents','onboarding-xxe.docx') in docs
assert 'LabOnly_' not in positive+negative+docs, 'A value escaped into output'
import shutil
if shutil.which('pdftotext'):
    assert 'MATCH\t'+os.path.join(root,'documents','onboarding.pdf')+'\t' in docs, 'PDF text not detected'
PY
collect_credentials_from_roots "$test_dir/documents" >"$test_dir/console"
[[ ${#FIND_SEV[@]} -ge 5 ]]
printf '%s\n' "${FIND_EVIDENCE[@]}" "${FIND_COMMANDS[@]}" >"$test_dir/findings"
! grep -q 'LabOnly_' "$test_dir/findings"
for commands in "${FIND_COMMANDS[@]}"; do bash -n <<<"$commands"; done
credential_fallback_scan "$test_dir/positive" "$test_dir/negative" >"$test_dir/fallback"
grep -q 'MATCH.*app.ini' "$test_dir/fallback"
! grep -q 'LabOnly_' "$test_dir/fallback"
! grep -q 'MATCH.*negative/' "$test_dir/fallback"
python3 - "$repo/tests/credential-cases.json" "$test_dir" <<'PY'
import json,os,sys
cases=json.load(open(sys.argv[1])); root=sys.argv[2]; native=open(root+'/fallback').read()
for i,case in enumerate(cases):
    if case['hit']:
        assert 'MATCH\t'+os.path.join(root,'positive',str(i),case['name'])+'\t' in native, 'Native reader missed '+case['name']
PY
have() { [[ $1 != python3 && $1 != pdftotext ]] && command -v "$1" >/dev/null 2>&1; }
credential_fallback_scan "$test_dir/documents" >"$test_dir/native-documents"
python3 - "$test_dir" <<'PY'
import os,sys
root=sys.argv[1]; docs=open(root+'/native-documents').read()
for name in ['onboarding.docx','accounts.xlsx','config-backup.zip','config.bak.gz','utf16.config','onboarding.pdf']:
    assert 'MATCH\t'+os.path.join(root,'documents',name)+'\t' in docs, 'Native document reader missed '+name+'\n'+docs
assert 'ordinary.docx' not in docs and 'do-not-extract' not in docs
assert 'LabOnly_' not in docs
assert 'MANUAL\t'+os.path.join(root,'documents','onboarding-xxe.docx') in docs
PY
[[ ! -e NEVER_EXECUTED ]]
printf 'Linux default credential content, noise exclusions, documents, archives, limits and value withholding: PASS\n'
