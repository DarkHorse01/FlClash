"""Prepare and check the one Windows x64 portable distribution."""
import os
import re
import struct
import sys
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile

OUTPUT = 'Dark-Horse-Windows-x64-portable.zip'
SKIP = {'.pdb', '.ilk', '.ipdb', '.iobj', '.map', '.dmp'}
BLOCK = {'.env', '.git', 'id_rsa', 'id_ed25519', 'config.yaml',
         'shared_preferences.json', 'database.sqlite', 'usage.sqlite'}
SUBSCRIPTION_SECRET = re.compile(
    rb'https?://[^\s"<>]{1,1024}[?&](?:token|access[_-]?token|api[_-]?key|secret)'
    rb'=[A-Za-z0-9_.%~-]{16,}', re.IGNORECASE,
)
PRIVATE_KEY = re.compile(rb'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----')
WORKSPACE = re.compile(
    rb'(?:[a-z]:[\\/](?:users[\\/][^\\/\x00]+[\\/](?:desktop|documents|downloads)'
    rb'|users[\\/][^\\/\x00]+[\\/]\.ssh)|/(?:home|Users)/[^/\x00]+/\.ssh)',
    re.IGNORECASE,
)


def is_x64_pe(data):
    if data[:2] != b'MZ' or len(data) < 64:
        return False
    offset = struct.unpack_from('<I', data, 60)[0]
    return data[offset:offset + 6] == b'PE\0\0\x64\x86'


def validate_path(raw):
    path = PurePosixPath(raw)
    if path.is_absolute() or '..' in path.parts or ':' in raw or '\\' in raw:
        raise ValueError('Unsafe path inside build ZIP')
    return path


def inspect(data, owner, inspect_pem):
    # Check identity in both common executable string encodings. Never print
    # matched contents to public Actions logs. Public CA certificates are okay.
    if any(needle in data.lower() for needle in owner):
        raise ValueError('Repository owner identity found in packaged content')
    if inspect_pem and (PRIVATE_KEY.search(data) or WORKSPACE.search(data)
                        or SUBSCRIPTION_SECRET.search(data)):
        raise ValueError('Potential credential or personal path found in packaged content')


def prepare(dist, license_path, repo_owner):
    candidates = [path for path in dist.glob('*.zip') if path.name != OUTPUT]
    if len(candidates) != 1:
        raise ValueError('Expected exactly one upstream portable ZIP')
    source, = candidates
    target = dist / OUTPUT
    owner = tuple(repo_owner.lower().encode(encoding)
                  for encoding in ('utf-8', 'utf-16le')) if repo_owner else ()
    seen = set()
    with ZipFile(source) as original, ZipFile(target, 'w', ZIP_DEFLATED) as clean:
        for entry in original.infolist():
            path = validate_path(entry.filename)
            if entry.is_dir() or path.suffix.lower() in SKIP:
                continue
            key = entry.filename.casefold()
            if key in seen:
                raise ValueError('Duplicate Windows path in build ZIP')
            seen.add(key)
            if (any(part.lower() in BLOCK for part in path.parts)
                    or path.suffix.lower() in {'.pfx', '.p12', '.key', '.sqlite'}):
                raise ValueError('Private configuration or credential file in build ZIP')
            payload = original.read(entry)
            inspect(entry.filename.encode(), owner, False)
            inspect(payload, owner, path.suffix.lower() not in {'.exe', '.dll'})
            if path.name == 'DarkHorse.exe' and not is_x64_pe(payload):
                raise ValueError('DarkHorse.exe is not an AMD64 Windows executable')
            if path.name == 'DarkHorse.exe' and 'Dark Horse'.encode('utf-16le') not in payload:
                raise ValueError('Dark Horse Windows branding not found')
            clean.writestr(entry.filename, payload)
        if 'license.txt' not in seen:
            clean.writestr('LICENSE.txt', license_path.read_bytes())
    required = {
        'darkhorse.exe', 'flclashcore.exe', 'flutter_windows.dll',
        'data/app.so', 'data/icudtl.dat',
    }
    # Windows Flutter writes the AOT library as data/app.so.
    if not required <= seen:
        target.unlink()
        raise ValueError('Portable ZIP is missing the Windows executable or Flutter runtime')
    with ZipFile(target) as clean:
        if clean.testzip() is not None:
            raise ValueError('Portable ZIP failed CRC verification')
    source.unlink()
    print(f'Verified {target.name}: one AMD64 portable archive')


if __name__ == '__main__':
    prepare(Path(sys.argv[1]), Path('LICENSE'),
            os.environ.get('BUILD_REPOSITORY_OWNER', ''))
