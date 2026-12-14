"""Linux directory handles keep extraction away from symlinks, including during writes."""
import os
import re
import shutil
import stat
import uuid
from contextlib import contextmanager
from pathlib import Path


class SecurityError(ValueError):
    pass


class BombSuspected(SecurityError):
    pass


def clean_name(name):
    name = name.replace('\\', '/')
    parts = [part for part in name.split('/') if part not in ('', '.')]
    if (not parts or name.startswith('/') or '\0' in name or '..' in parts
            or any(re.match('[A-Za-z]:', part) for part in parts)):
        raise SecurityError('压缩包包含不安全的路径')
    return '/'.join(parts)


def validate_dest(entry_name: str, dest_dir: str) -> str:
    root = os.path.realpath(dest_dir)
    if root != os.path.abspath(dest_dir):
        raise SecurityError('目标目录包含符号链接')
    path = os.path.join(root, clean_name(entry_name))
    resolved = os.path.realpath(path)
    if not resolved.startswith(root.rstrip('/') + '/') or resolved != path:
        raise SecurityError('目标路径越界或包含符号链接')
    return path


@contextmanager
def directory(path):
    if not os.path.isabs(path) or '..' in Path(path).parts:
        raise SecurityError('目录路径无效')
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_PATH
    fd = os.open('/', flags)
    try:
        for part in Path(path).parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def regular_file(path):
    parent, name = os.path.split(path)
    with directory(parent) as fd:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
            raise SecurityError('只能打开普通文件')
        with os.fdopen(os.open(name, flags, dir_fd=fd), 'rb') as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise SecurityError('文件类型已变化')
            yield file


def info(fd, name):
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def unchanged(expected, current):
    # Publishing and backing up via hard links changes ctime and link count.
    return (current is not None and os.path.samestat(expected, current)
            and expected.st_size == current.st_size and expected.st_mtime_ns == current.st_mtime_ns)


class Output:
    """Publish complete files only. Keep replaced originals until the task commits."""
    def __init__(self, root, policy, sources, authorize, task):
        self.root = root
        self.policy = policy
        self.sources = sources
        self.authorize = authorize
        self.task = task
        self.created = {}
        self.files = []
        self.checked = set()
        self.next_check = 64 << 20

    def prepare(self, entries, create_folder=False):
        base = os.path.dirname(self.root) if create_folder else self.root
        self.authorize(base, True)
        disk_root = base
        needs_folder = False
        with directory(base) as fd:
            if create_folder:
                name = os.path.basename(self.root)
                validate_dest(name, base)
                existing = info(fd, name)
                if existing is None:
                    needs_folder = True
                else:
                    if not stat.S_ISDIR(existing.st_mode):
                        raise SecurityError('同名文件已存在，无法新建文件夹')
                    self.authorize(self.root, True)
                    disk_root = self.root
        total = 0
        for entry in entries:
            self.task.check()
            if entry['kind'] == 'link':
                self.task.warn('跳过链接或特殊文件：' + entry['name'])
                continue
            path = validate_dest(entry['name'], self.root)
            if path in self.sources:
                raise SecurityError('不能覆盖源压缩包')
            total += entry['size']
        if total > shutil.disk_usage(disk_root).free:
            raise SecurityError('目标磁盘剩余空间不足')
        self.task.total = total
        if needs_folder:
            self.task.check()
            self.make_dirs(self.root, base)

    def make_dirs(self, path, parent=None):
        parent = parent or self.root
        for part in Path(path).relative_to(parent).parts:
            child = validate_dest(part, parent)
            with directory(parent) as fd:
                current = info(fd, part)
                if current is None:
                    os.mkdir(part, 0o755, dir_fd=fd)
                    self.created[child] = info(fd, part)
                elif not stat.S_ISDIR(current.st_mode):
                    raise SecurityError('目录与现有文件冲突')
                elif child not in self.checked and child not in self.created:
                    self.authorize(child, True)
                    self.checked.add(child)
            parent = child

    def write(self, entry, reader, compressed):
        path = validate_dest(entry['name'], self.root)
        if entry['kind'] == 'dir':
            self.make_dirs(path)
            return
        parent, name = os.path.split(path)
        self.make_dirs(parent)
        with directory(parent) as fd:
            existing = info(fd, name)
            if existing and self.policy == 'skip':
                self.task.warn('已跳过同名文件：' + entry['name'])
                self.task.processed += entry['size']
                return
            if existing and self.policy == 'rename':
                stem, suffix = os.path.splitext(name)
                number = 1
                while existing:
                    self.task.check()
                    name = f'{stem} ({number}){suffix}'
                    path = validate_dest(name, parent)
                    existing = info(fd, name)
                    number += 1
            if existing:
                if not stat.S_ISREG(existing.st_mode) or path in self.sources:
                    raise SecurityError('无法覆盖此目标')
                self.authorize(path, True, replace=True)

            temp = '.unbox-' + uuid.uuid4().hex
            validate_dest(temp, parent)
            handle = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644, dir_fd=fd)
            try:
                with os.fdopen(handle, 'wb') as out, reader() as src:
                    written = 0
                    while True:
                        self.task.check()
                        chunk = src.read(256 << 10)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > entry['size']:
                            raise SecurityError('解压数据超过声明大小')
                        out.write(chunk)
                        self.task.processed += len(chunk)
                        self.task.written += len(chunk)
                        if self.task.written >= self.next_check:
                            self.next_check += 64 << 20
                            if self.task.written > 1 << 30 and self.task.written > 200 * compressed:
                                raise BombSuspected('疑似压缩炸弹，已停止解压')
                    if written != entry['size']:
                        raise ValueError('解压数据不完整')
                    out.flush()
                    identity = os.fstat(handle)
                self.task.check()
                backup = None
                if existing:
                    backup = temp + '.bak'
                    validate_dest(backup, parent)
                    os.link(name, backup, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                    try:
                        if not unchanged(existing, info(fd, backup)):
                            raise SecurityError('目标文件已变化')
                        os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
                    except BaseException:
                        os.unlink(backup, dir_fd=fd)
                        raise
                else:
                    os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
                self.files.append((parent, name, identity, backup, existing))
            finally:
                if info(fd, temp):
                    os.unlink(temp, dir_fd=fd)

    def finish(self, rollback):
        for parent, name, identity, backup, original in reversed(self.files):
            try:
                with directory(parent) as fd:
                    if backup and not unchanged(original, info(fd, backup)):
                        self.task.warn('备份已变化，请手动检查：' + os.path.join(parent, backup))
                        continue
                    if rollback:
                        if not unchanged(identity, info(fd, name)):
                            self.task.warn('文件已变化，未回滚：' + os.path.join(parent, name)
                                           + ('，原文件备份：' + backup if backup else ''))
                        elif backup:
                            os.replace(backup, name, src_dir_fd=fd, dst_dir_fd=fd)
                        else:
                            os.unlink(name, dir_fd=fd)
                    elif backup:
                        os.unlink(backup, dir_fd=fd)
            except OSError:
                self.task.warn('请检查文件及临时备份：' + name)
        if rollback:
            for path, identity in reversed(self.created.items()):
                try:
                    parent, name = os.path.split(path)
                    with directory(parent) as fd:
                        current = info(fd, name)
                        if current and os.path.samestat(identity, current):
                            os.rmdir(name, dir_fd=fd)
                except OSError:
                    self.task.warn('未能清理目录：' + path)
