"""Check both fnpack outputs against the checkout without extracting them."""
import io
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify(arch, platform, machine):
    package_path = ROOT / 'dist' / f'Unbox-{arch}.fpk'
    with tarfile.open(package_path) as package:
        lines = package.extractfile('manifest').read().decode().splitlines()
        pairs = (line.split('=', 1) for line in lines if '=' in line)
        manifest = {key.strip(): value.strip() for key, value in pairs}
        assert manifest['platform'] == platform
        assert manifest['appname'] == manifest['display_name'] == 'Unbox'
        assert package.getmember('cmd/main').mode & 0o111
        payload = io.BytesIO(package.extractfile('app.tgz').read())
    with tarfile.open(fileobj=payload) as app:
        assert 'bin/License.txt' in app.getnames()
        assert not any(n.endswith(('.pyc', '.db', '.sock')) for n in app.getnames())
        assert app.getmember('bin/7zz').mode & 0o111
        exe = app.extractfile('bin/7zz').read()
        assert int.from_bytes(exe[18:20], 'little') == machine
        assert exe == (ROOT / '7-zip' / f'{arch}.7zzs').read_bytes()
        for folder in ('server', 'www', 'ui'):
            for source in (ROOT / 'app' / folder).rglob('*'):
                if source.is_file() and '__pycache__' not in source.parts:
                    name = str(source.relative_to(ROOT / 'app'))
                    assert source.read_bytes() == app.extractfile(name).read(), name
    print(f'{package_path.name} 校验通过')


if __name__ == '__main__':
    verify('x86_64', 'x86', 62)
    verify('arm64', 'arm', 183)
