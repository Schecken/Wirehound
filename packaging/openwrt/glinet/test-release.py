"""Validate packaged private output without reading the signing key."""
import base64
import hashlib
import gzip
from pathlib import Path
import subprocess
import sys
from playwright.sync_api import sync_playwright, expect

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from feed import member

usign, output = sys.argv[1:]
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path='/usr/bin/chromium')
    for release in sorted(Path(output).resolve().iterdir()):
        if not release.is_dir():
            continue
        subprocess.run(['sha256sum','-c','SHA256SUMS'], cwd=release,check=True,stdout=subprocess.DEVNULL)
        subprocess.run([str(Path(usign).resolve()),'-V','-p','feed.pub','-m','Packages','-x','Packages.sig'],
                       cwd=release,check=True)
        index=(release/'Packages').read_bytes()
        assert gzip.decompress((release/'Packages.gz').read_bytes()) == index
        frame=next(release.glob('*.whupdate')).read_bytes()
        magic, header, signature, body=frame.split(b'\n',3)
        assert magic == b'WH1' and base64.b64decode(header) == index
        assert base64.b64decode(signature) == (release/'Packages.sig').read_bytes()
        ipk=next(release.glob('*.ipk'))
        assert body == ipk.read_bytes() and hashlib.sha256(body).hexdigest().encode() in index
        assert member(member(body, 'data.tar.gz'), 'usr/share/wirehound/import.pub') == (release/'feed.pub').read_bytes()
        page=browser.new_page(viewport={'width':360,'height':840})
        network=[]
        page.on('request',lambda req: network.append(req.url) if req.url.startswith(('http:','https:')) else None)
        page.goto((release/'Check-installer.html').as_uri())
        expect(page.locator('#browse')).to_be_enabled()
        assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
        picker=page.locator('#file')
        picker.set_input_files(str(ipk))
        expect(page.locator('#message')).to_contain_text('Installer matches')
        picker.set_input_files({'name':'changed.ipk','mimeType':'application/octet-stream','buffer':body[:-1]+bytes([body[-1]^1])})
        expect(page.locator('#message')).to_contain_text('Do not install')
        assert not network
        page.close()
        print('PASS bundle, pin, browser verification and altered installer rejection',release.name)
    browser.close()
