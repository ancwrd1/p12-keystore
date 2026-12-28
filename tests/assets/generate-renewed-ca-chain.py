from pathlib import Path
import subprocess,tempfile
# Requires the OpenSSL CLI only when regenerating these disposable test keys.
output=Path(__file__).resolve().parent/'renewed-ca-chain.p12'
def run(*args):
    return subprocess.run(['openssl',*map(str,args)],check=True,capture_output=True).stdout
with tempfile.TemporaryDirectory() as d:
    root=Path(d)
    for name in ['old','new','leaf']:
        run('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256','-out',root/f'{name}.key')
    # The same CA name with two keys. The leaf is signed by the new one, and the old one comes first in the file.
    for name in ['old','new']:
        run('req','-new','-x509','-subj','/CN=Issuing CA','-key',root/f'{name}.key','-out',root/f'{name}.pem','-days','36500','-addext','keyUsage=critical,keyCertSign,cRLSign')
    run('req','-new','-subj','/CN=leaf','-key',root/'leaf.key','-out',root/'leaf.csr')
    (root/'leaf.cnf').write_text('subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n')
    run('x509','-req','-in',root/'leaf.csr','-CA',root/'new.pem','-CAkey',root/'new.key','-set_serial','2','-days','36500','-extfile',root/'leaf.cnf','-out',root/'leaf.pem')
    run('verify','-CAfile',root/'new.pem',root/'leaf.pem')
    (root/'cas.pem').write_text((root/'old.pem').read_text()+(root/'new.pem').read_text())
    run('pkcs12','-export','-inkey',root/'leaf.key','-in',root/'leaf.pem','-certfile',root/'cas.pem','-name','identity','-iter','1000','-passout','pass:fixture-password','-out',output)
print('Generated disposable renewed-CA chain fixture.')
