"""Archive metadata and streaming readers. External tools never choose output paths."""
import os
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import uuid
import zipfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

import encoding
from cache import index_key
from security import SecurityError, clean_name, regular_file, validate_dest


def seven_path(machine):
    names = {'x86_64': 'x86_64', 'amd64': 'x86_64', 'aarch64': 'arm64', 'arm64': 'arm64'}
    arch = names.get(machine.lower())
    if not arch:
        raise RuntimeError(f'7-Zip 不支持当前 CPU 架构 {machine}')
    return Path(__file__).resolve().parents[1] / 'bin' / f'{arch}.7zzs'


SEVEN = seven_path(platform.machine())
NESTED_LIMIT = 64 << 20
FORMATS = ('.zip', '.7z', '.rar', '.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz2',
           '.tar.xz', '.txz', '.7z.001', '.zip.001')
PASSWORD_ERROR = '压缩包损坏、缺少分卷或密码不正确，请检查后重试'


class PasswordRequired(ValueError):
    def __init__(self, message='此文件已加密，请输入密码'):
        super().__init__(message)
        self.depth = None


def archive_folder(params):
    """Use the innermost archive's basename, without a compound or volume suffix."""
    source = params['nested'][-1]['name'] if params['nested'] else params['path']
    name = os.path.basename(source)
    suffix = re.search(r'\.part0*1\.rar\Z', name, re.I)
    if suffix:
        stem = name[:suffix.start()]
    else:
        stem = next((name[:-len(ext)] for ext in FORMATS if name.lower().endswith(ext)), '')
    if stem in ('', '.', '..') or '\\' in stem or re.match('[A-Za-z]:', stem):
        return None
    return stem


def volumes(path):
    """Expose only recognized sibling volumes. Each one gets its own ACL check."""
    parent, name = os.path.split(path)
    if name.lower().endswith('.001'):
        pattern = re.escape(name[:-3]) + r'\d{3,}'
    elif match := re.fullmatch(r'(.*\.part)0*1\.rar', name, re.I):
        pattern = re.escape(match[1]) + r'\d+\.rar'
    elif name.lower().endswith('.rar'):
        pattern = re.escape(name[:-3]) + r'r\d\d'
    elif name.lower().endswith('.zip'):
        pattern = re.escape(name[:-3]) + r'z\d{2,}'
    else:
        return []
    return [os.path.join(parent, f) for f in os.listdir(parent)
            if f != name and re.fullmatch(pattern, f, re.I)]


class Seven:
    def __init__(self, sources, password, stack, temp):
        self.password = (password + '\n').encode()
        self.fds = [file.fileno() for file in sources.values()]
        self.source = f'/proc/self/fd/{self.fds[0]}'
        if len(sources) > 1:
            folder = validate_dest(uuid.uuid4().hex, temp)
            os.mkdir(folder, 0o700)
            stack.callback(shutil.rmtree, folder)
            for path, fd in zip(sources, self.fds):
                target = validate_dest(os.path.basename(path), folder)
                os.symlink(f'/proc/self/fd/{fd}', target)
            self.source = os.path.join(folder, os.path.basename(next(iter(sources))))

    def command(self, op, *args):
        return [str(SEVEN), op, '-sccUTF-8', '-scsUTF-8', '-spd', *args, '--', self.source]

    def listing(self, task):
        with subprocess.Popen(self.command('l', '-slt', '-ba'), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              pass_fds=self.fds, preexec_fn=lower_priority) as proc:
            try:
                if task:
                    task.attach(proc)
                listing, _ = proc.communicate(self.password, timeout=120)
                if proc.returncode:
                    if b'Enter password:' in listing:
                        if self.password != b'\n':
                            raise PasswordRequired(PASSWORD_ERROR)
                        raise PasswordRequired()
                    raise ValueError(PASSWORD_ERROR)
            finally:
                if proc.poll() is None:
                    proc.kill()
                if task:
                    task.detach(proc)
        rows = []
        for block in listing.decode().strip('\n').split('\n\n'):
            if not block:
                continue
            fields = dict(line.split(' = ', 1) for line in block.split('\n') if ' = ' in line)
            if not fields.get('Path') or not fields.get('Size', '').isdecimal():
                raise ValueError('无法解析压缩包目录')
            attrs = fields.get('Attributes', '')
            kind = 'dir' if fields.get('Folder') == '+' or attrs.startswith('D') else 'file'
            if (fields.get('Symbolic Link') or fields.get('Hard Link')
                    or re.search(r'(?:^| )[lcbps][rwx-]{9}', attrs)):
                kind = 'link'
            rows.append(dict(name=fields['Path'], kind=kind, size=int(fields['Size']),
                             encrypted=fields.get('Encrypted') == '+'))
        return rows

    @contextmanager
    def read(self, name, task, encrypted):
        cmd = self.command('x', '-so') + [name]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, pass_fds=self.fds,
                              preexec_fn=lower_priority) as proc:
            try:
                if task:
                    task.attach(proc)
                proc.stdin.write(self.password)
                proc.stdin.close()
                yield proc.stdout
                if proc.wait():
                    if encrypted:
                        raise PasswordRequired(PASSWORD_ERROR)
                    raise ValueError(PASSWORD_ERROR)
            finally:
                if proc.poll() is None:
                    proc.kill()
                if task:
                    task.detach(proc)


def lower_priority():
    os.nice(10)


def zip_index(archive):
    infos = archive.infolist()
    entries = []
    for item in infos:
        mode = item.external_attr >> 16
        kind = 'dir' if item.is_dir() else 'file'
        if stat.S_IFMT(mode) and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            kind = 'link'
        entries.append(dict(name=item.orig_filename, utf8=bool(item.flag_bits & 0x800),
                            kind=kind, size=item.file_size, encrypted=bool(item.flag_bits & 1)))
    return dict(encoding_detected=encoding.detect(infos), entries=entries)


def tar_index(archive, task):
    entries = []
    for item in archive:
        if task:
            task.check()
        kind = 'dir' if item.isdir() else 'file' if item.isfile() else 'link'
        entries.append(dict(name=item.name, kind=kind, size=item.size, encrypted=False))
    return dict(encoding_detected=None, entries=entries)


class Tree:
    def __init__(self, data, codec):
        self.detected = data['encoding_detected']
        self.codec = (codec or self.detected) if self.detected else None
        if self.codec and self.codec not in encoding.ENCODINGS:
            raise ValueError('不支持该文件名编码')
        self.entries = {}
        self.folders = {'': {}}
        self.encrypted_folders = set()
        for index, entry in enumerate(data['entries']):
            raw = entry['name']
            if self.codec:
                raw = encoding.decode(raw, entry['utf8'], self.codec)
            if entry['kind'] == 'dir' and raw in ('.', './'):
                continue
            name = clean_name(raw)
            name.encode('utf-8')
            if name in self.entries and entry['kind'] == self.entries[name]['kind'] == 'dir':
                continue
            if name in self.entries or (name in self.folders and entry['kind'] != 'dir'):
                raise ValueError('存在重名条目，请检查编码或压缩包')
            entry.update(name=name, index=index, raw=raw)
            self.entries[name] = entry
            parent = ''
            encrypted = entry['kind'] == 'file' and entry['encrypted']
            if encrypted:
                self.encrypted_folders.add(parent)
            for part in name.split('/')[:-1]:
                child = f'{parent}/{part}' if parent else part
                if child in self.entries and self.entries[child]['kind'] != 'dir':
                    raise ValueError('压缩包内文件与目录同名')
                self.folders[parent].setdefault(child, dict(name=child, kind='dir', size=0))
                self.folders.setdefault(child, {})
                parent = child
                if encrypted:
                    self.encrypted_folders.add(parent)
            self.folders[parent][name] = entry
            if entry['kind'] == 'dir':
                self.folders.setdefault(name, {})

        for folder, children in self.folders.items():
            self.folders[folder] = sorted(children.values(), key=lambda row: (
                row['kind'] != 'dir', row['name'].casefold()))

    def requires_password(self, name):
        if name in self.folders:
            return name in self.encrypted_folders
        entry = self.entries.get(name)
        return bool(entry and entry['kind'] == 'file' and entry['encrypted'])

    def page(self, folder, offset, compressed):
        if folder not in self.folders:
            raise ValueError('压缩包内目录不存在')
        rows = self.folders[folder]
        return dict(encoding_detected=self.detected, encoding=self.codec,
                    count=len(rows), total=len(self.entries), compressed=compressed,
                    has_encrypted=self.requires_password(''),
                    entries=[dict(name=e['name'], size=e['size'], kind=e['kind'],
                                  encrypted=self.requires_password(e['name']))
                             for e in rows[offset:offset + 300]])

    def select(self, names):
        wanted = set(names)
        if any(n not in self.entries and n not in self.folders for n in wanted):
            raise ValueError('选择的条目已变化，请重新打开压缩包')
        return [e for name, e in self.entries.items() if not wanted or name in wanted
                or any(str(p) in wanted for p in Path(name).parents)]

    def member(self, name):
        entry = self.entries.get(name)
        if not entry or entry['kind'] != 'file':
            raise ValueError('请选择普通文件')
        return entry


class Archive:
    def __init__(self, sources, password, stack, temp, cache, key, codec, refresh, task):
        name, file = next(iter(sources.items()))
        self.compressed = sum(os.fstat(f.fileno()).st_size for f in sources.values())
        self.password = password
        self.seven = Seven(sources, password, stack, temp)
        self.zip = self.tar = None
        self.file = file
        self.stack = stack
        self.external_names = None
        lower = name.lower()
        if not lower.endswith(FORMATS):
            raise ValueError('暂不支持此压缩格式')
        self.is_tar = False
        if len(sources) > 1 or lower.endswith(('.7z', '.rar', '.001')):
            def build():
                return dict(encoding_detected=None, entries=self.seven.listing(task))
        elif lower.endswith('.zip'):
            def build():
                return zip_index(self.open_zip())
        else:
            self.is_tar = True

            def build():
                return tar_index(self.open_tar(), task)

        # Never serve an encrypted header from a cache that bypasses authentication.
        if key and not password and len(sources) == 1 and task is None:
            self.tree = cache.tree(key, codec, refresh, build, Tree)
        else:
            self.tree = Tree(build(), codec)

    def open_zip(self):
        if self.zip is None:
            self.zip = self.stack.enter_context(zipfile.ZipFile(self.file))
        return self.zip

    def open_tar(self):
        if self.tar is None:
            self.file.seek(0)
            self.tar = self.stack.enter_context(tarfile.open(fileobj=self.file, mode='r:*'))
        return self.tar

    def read(self, entry, task=None, dest=None):
        index = entry['index']
        if entry['encrypted'] and not self.password:
            raise PasswordRequired()
        if self.tree.codec:
            archive = self.open_zip()
            item = archive.infolist()[index]
            if (encoding.decode(item.orig_filename, item.flag_bits & 0x800, self.tree.codec) != entry['raw']
                    or item.file_size != entry['size']):
                raise ValueError('文件已变化，请刷新目录')
            try:
                return archive.open(item, pwd=self.password.encode() or None)
            except NotImplementedError:
                if self.external_names is None:
                    self.external_names = self.seven.listing(task)
                return self.seven.read(self.external_names[index]['name'], task, entry['encrypted'])
            except RuntimeError:
                if entry['encrypted']:
                    raise PasswordRequired(PASSWORD_ERROR) from None
                raise ValueError(PASSWORD_ERROR) from None
        if self.is_tar:
            archive = self.open_tar()
            item = archive.getmembers()[index]
            if not item.isfile() or item.name != entry['raw'] or item.size != entry['size']:
                raise SecurityError('条目已变化，请刷新目录')
            if dest and hasattr(tarfile, 'data_filter'):
                tarfile.data_filter(item, dest)
            return archive.extractfile(item)
        return self.seven.read(entry['raw'], task, entry['encrypted'])


def nested_source(archive, name, stack, task):
    entry = archive.tree.member(name)
    if entry['size'] > NESTED_LIMIT:
        raise ValueError('嵌套压缩包超过 64 MiB，请先解压')
    inner = stack.enter_context(os.fdopen(os.memfd_create('unbox'), 'w+b'))
    with archive.read(entry, task) as stream:
        while True:
            if task:
                task.check()
            chunk = stream.read(256 << 10)
            if not chunk:
                break
            if inner.tell() + len(chunk) > entry['size']:
                raise SecurityError('嵌套压缩包超过声明大小')
            inner.write(chunk)
    if inner.tell() != entry['size']:
        raise ValueError('嵌套压缩包不完整')
    inner.seek(0)
    return {entry['name']: inner}


@contextmanager
def open_archive(params, passwords, access, cache, temp, task=None):
    path, nested = params['path'], params['nested']
    if len(nested) > 3:
        raise SecurityError('最多打开三层嵌套压缩包')
    with ExitStack() as stack:
        access(path)
        sources = {path: stack.enter_context(regular_file(path))}
        key = index_key(path, os.fstat(sources[path].fileno()))
        for sibling in volumes(path):
            access(sibling)
            sources[sibling] = stack.enter_context(regular_file(sibling))
        source_paths = set(sources)
        for depth in range(len(nested) + 1):
            codec = params['encoding'] if depth == len(nested) else nested[depth]['encoding']
            try:
                archive = Archive(sources, passwords[depth], stack, temp, cache, key, codec, params['refresh'], task)
                if depth == len(nested):
                    break
                sources = nested_source(archive, nested[depth]['name'], stack, task)
                key = None
            except PasswordRequired as exc:
                exc.depth = depth
                raise
        archive.source_paths = source_paths
        yield archive
