import http.client
import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'app/server'))
import access
import archives
import server
from cache import IndexCache
from security import BombSuspected, Output, SecurityError, validate_dest
from tasks import Task, Canceled

SEVEN = archives.SEVEN


class ArchitectureTests(unittest.TestCase):
    def test_seven_path(self):
        for machine, filename in [('x86_64', 'x86_64.7zzs'), ('AMD64', 'x86_64.7zzs'),
                                  ('aarch64', 'arm64.7zzs'), ('arm64', 'arm64.7zzs')]:
            with self.subTest(machine=machine):
                self.assertEqual(archives.seven_path(machine), ROOT / 'app/bin' / filename)

    def test_unsupported_architecture(self):
        with self.assertRaisesRegex(RuntimeError, 'armv7l'):
            archives.seven_path('armv7l')


def allow(*args, **kwargs):
    pass


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        for name, value in files.items():
            archive.writestr(name, value)
    return buf.getvalue()


class TestCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / 'sample.zip'
        self.dest = self.root / 'out'
        self.dest.mkdir()
        self.service = server.Service(self.root, lambda uid: allow)
        self.addCleanup(self.service.tasks.stop)

    def call(self, action='list', uid=1, **kw):
        data = dict(path=str(self.source), dest=str(self.dest), session='abc')
        data.update(kw)
        return self.service.dispatch(uid, action, data)

    def extract(self, expected='done', **kw):
        self.call('extract', **kw)
        self.service.tasks.queue.join()
        task = self.call('tasks')[0]
        self.assertEqual(task['state'], expected, task)
        self.assertEqual(list(self.service.tasks.tmp.iterdir()), [])
        return task

    def preview(self, name, **kw):
        data = dict(path=str(self.source), name=name, session='abc')
        data.update(kw)
        with self.service.stream(1, data) as (src, size, _, _):
            result = src.read()
            self.assertEqual(len(result), size)
            return result

    def test_delete_task_history(self):
        archive = make_zip({'first':'a'})
        self.source.write_bytes(archive)
        task = self.extract()
        with self.assertRaises(ValueError):
            self.call('tasks/delete', uid=2, id=task['id'])
        self.assertEqual(self.call('tasks'), [task])
        self.call('tasks/delete', id=task['id'])
        self.assertEqual(self.call('tasks'), [])
        self.assertEqual(self.source.read_bytes(), archive)
        self.assertEqual((self.dest / 'first').read_text(), 'a')

    def test_paths(self):
        (self.dest / 'link').symlink_to(self.root)
        for name in ('', '.', '..', '../bad', '/abs', 'C:\\test', 'a/../b', 'a\\..\\b',
                     'link/evil', 'a\0b', '//server', './D:evil'):
            with self.subTest(name=name), self.assertRaises(SecurityError):
                validate_dest(name, self.dest)
        self.assertEqual(validate_dest('./a/b', self.dest), str(self.dest / 'a/b'))
        self.source.write_bytes(make_zip({'ok': 'foo', 'link/evil': 'bad'}))
        self.extract('failed')
        self.assertFalse((self.root / 'evil').exists())
        self.assertFalse((self.dest / 'ok').exists())

    def test_zip_listing_nested_and_download(self):
        self.source.write_bytes(make_zip({'目录/a.txt':'中文','inner.zip':make_zip({'b':'nested'})}))
        self.assertEqual(self.call()['entries'][0]['name'], '目录')
        self.assertEqual(self.call(folder='目录')['entries'][0]['size'], 6)
        nested = [dict(name='inner.zip')]
        self.assertEqual(self.preview('b', nested=nested), b'nested')
        self.extract(nested=nested)
        self.assertEqual((self.dest / 'b').read_bytes(), b'nested')
        with self.assertRaises(ValueError):
            self.call(nested=nested*4)
        ticket = self.call('download', name='目录/a.txt')['url'].split('/')[-1]
        with self.assertRaises(PermissionError):
            with self.service.stream(2, ticket=ticket):
                pass
        with self.service.stream(1, ticket=ticket) as (file, *_):
            self.assertEqual(file.read().decode(), '中文')
        with self.assertRaises(PermissionError):
            with self.service.stream(1, ticket=ticket):
                pass

    def test_zip_gbk_manual_and_flag(self):
        data = make_zip({'aaaa.txt':'legacy', '中文.md':'utf8', 'bbbb.dat':'number'})
        self.source.write_bytes(data.replace(b'aaaa', '测试'.encode('gbk')).replace(b'bbbb', b'1234'))
        self.assertEqual(self.call()['encoding_detected'], 'gbk')
        self.assertEqual(self.preview('测试.txt'), b'legacy')
        big5 = '测试'.encode('gbk').decode('big5', errors='replace') + '.txt'
        self.extract(encoding='big5')
        self.assertTrue((self.dest / big5).exists())
        self.assertTrue((self.dest / '中文.md').exists())

    def test_select_conflicts_and_history(self):
        self.source.write_bytes(make_zip({'folder/report.txt':'one', 'skip':'two'}))
        file = self.dest / 'folder/report.txt'
        self.extract(names=['folder'])
        self.assertFalse((self.dest / 'skip').exists())
        file.write_text('original')
        self.assertTrue(self.extract()['warnings'])
        self.assertEqual(file.read_text(), 'original')
        self.extract(policy='rename')
        self.assertEqual((file.parent / 'report (1).txt').read_text(), 'one')
        self.extract(policy='overwrite', names=['folder/report.txt'])
        self.assertEqual(file.read_text(), 'one')
        self.assertFalse(list(file.parent.glob('.unbox-*')))
        self.assertEqual(self.call('tasks', uid=2), [])

    def test_tar_links_and_cache(self):
        self.source = self.root / 'test.tar.gz'
        with tarfile.open(self.source, 'w:gz') as tar:
            item = tarfile.TarInfo('./file')
            item.size = 4
            tar.addfile(item, io.BytesIO(b'test'))
            for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
                item = tarfile.TarInfo('link' + kind.decode())
                item.type, item.linkname = kind, '../file'
                tar.addfile(item)
        self.assertEqual(self.call()['count'], 4)
        self.assertEqual(self.preview('file'), b'test')
        self.assertEqual(len(self.extract()['warnings']), 3)
        self.assertEqual(os.listdir(self.dest), ['file'])

    def add_encrypted(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        subprocess.run([str(SEVEN), 'a', '-p', '-mem=AES256', '--', str(self.source), name],
                       cwd=self.root, check=True, stdout=subprocess.DEVNULL, input=b'secret\nsecret\n')

    def test_extract_requires_password_before_queue(self):
        self.source.write_bytes(make_zip({'docs/': '', 'docs/public.txt': 'public', 'other/readme': 'ok'}))
        self.add_encrypted('docs/sub/private.txt', b'private')
        page = self.call()
        self.assertTrue(page['has_encrypted'])
        self.assertFalse(page['password_set'])
        self.assertEqual([(e['name'], e['encrypted']) for e in page['entries']],
                         [('docs', True), ('other', False)])
        self.assertTrue(self.call(folder='other')['has_encrypted'])
        self.assertTrue(self.call(folder='docs')['entries'][0]['encrypted'])
        with patch.object(archives, 'zip_index', side_effect=AssertionError('rescanned')):
            for names in ([], ['docs'], ['docs/sub'], ['other', 'docs/sub/private.txt']):
                with self.subTest(names=names), self.assertRaises(archives.PasswordRequired):
                    self.call('extract', names=names, create_folder=True, password='')
        self.assertEqual(self.call('tasks'), [])
        self.assertEqual(list(self.dest.iterdir()), [])
        self.extract(names=['docs/public.txt', 'other'])
        self.assertEqual((self.dest / 'docs/public.txt').read_text(), 'public')
        self.extract(names=['docs/sub'], password='secret', create_folder=True)
        self.assertEqual((self.dest / 'sample/docs/sub/private.txt').read_bytes(), b'private')
        self.assertTrue(self.call()['password_set'])
        self.assertFalse(self.call(session='other')['password_set'])
        self.extract()
        self.assertNotIn(b'secret', (self.root / 'tasks.db').read_bytes())
        self.service.secrets.clear()
        with self.assertRaises(archives.PasswordRequired):
            self.call('extract')
        self.assertEqual(len(self.call('tasks')), 3)

    def test_nested_password_before_queue(self):
        self.add_encrypted('inner.zip', make_zip({'file.txt': 'inner'}))
        nested = [dict(name='inner.zip')]
        for password in ('', 'wrong'):
            with self.subTest(password=password), self.assertRaises(archives.PasswordRequired) as error:
                self.call('extract', nested=nested, password=password, password_depth=0)
            self.assertEqual(error.exception.depth, 0)
        self.assertEqual(self.call('tasks'), [])
        self.extract(nested=nested, password='secret', password_depth=0)
        self.assertFalse(self.call(nested=nested)['password_set'])
        self.assertEqual((self.dest / 'file.txt').read_text(), 'inner')

    def test_external_formats(self):
        for filename, options in [('aes.zip',['-mem=AES256']), ('encrypted.7z',['-mhe=on']),
                                  ('split.7z',['-v60b'])]:
            with self.subTest(filename=filename):
                text = self.root / '中文.txt'
                text.write_bytes(b'sample')
                self.source = self.root / filename
                subprocess.run([str(SEVEN),'a','-psecret',*options,'--',str(self.source),text.name],
                               stdout=subprocess.DEVNULL, cwd=self.root, check=True)
                if 'split' in filename:
                    self.source = self.root / (filename + '.001')
                with self.assertRaises(archives.PasswordRequired):
                    self.call('extract')
                self.assertEqual(self.call(password='secret')['entries'][0]['name'], text.name)
                self.assertEqual(self.preview(text.name), b'sample')
                self.extract(policy='overwrite')
                self.assertEqual((self.dest / text.name).read_bytes(), b'sample')
                self.assertNotIn(b'secret', (self.root / 'tasks.db').read_bytes())
                if filename == 'encrypted.7z':
                    with self.assertRaises(ValueError):
                        self.call(session='another')
                    with self.assertRaises(ValueError):
                        self.call(uid=2)

    def test_rollback(self):
        self.source.write_bytes(make_zip({'first':'new','second':'another','third':'invalid'}))
        first = self.dest / 'first'
        first.write_text('original')
        (self.dest / 'third').mkdir()
        self.extract('failed', policy='overwrite')
        self.assertEqual(first.read_text(), 'original')
        self.assertEqual(sorted(os.listdir(self.dest)), ['first','third'])

    def test_cancel_and_bomb(self):
        for cancel in (True, False):
            task = Task(1, {}, [])
            out = Output(str(self.dest), 'skip', {}, allow, task)
            entry = dict(kind='file', name='dir/test', size=1)
            out.prepare([entry])
            out.write(entry, lambda: io.BytesIO(b'x'), 1)
            entry['name'] = 'dir/test2'
            if cancel:
                task.cancel()
            else:
                task.written = 1 << 30
            with self.assertRaises(Canceled if cancel else BombSuspected):
                out.write(entry, lambda: io.BytesIO(b'y'), 1)
            out.finish(True)
            self.assertEqual(os.listdir(self.dest), [])

    def test_acl(self):
        with patch.object(access, 'user_roots', return_value=[str(self.root)]), \
             patch.object(access, 'check_acl', side_effect=lambda uid, paths: {p:dict(readable=True) for p in paths}):
            acl = access.Access(2)
            with self.assertRaises(PermissionError):
                acl(str(self.dest), True)
            with self.assertRaises(PermissionError):
                acl(str(self.dest) + '/../../bad')
            with self.assertRaises(PermissionError):
                acl('/etc/other')
            self.assertEqual(acl.browse(str(self.root))['entries'][0]['path'], str(self.dest))

    def test_file_entry_matches_supported_formats(self):
        entry = json.loads((ROOT / 'app/ui/config').read_text())['.url']['Unbox.Application']
        self.assertEqual(entry['title'], 'Unbox')
        self.assertIn('display_name = Unbox', (ROOT / 'manifest').read_text().splitlines())
        self.assertCountEqual(entry['fileTypes'], [ext[1:] for ext in archives.FORMATS])

    @patch.dict(os.environ, {'TRIM_DATA_ACCESSIBLE_PATHS': ''})
    @patch.object(access, 'check_acl')
    @patch.object(access, 'user_roots')
    def test_open_archive_requests_parent_and_rechecks_acl(self, roots, acl):
        self.source = self.root / '中文 归档.ZIP'
        self.source.write_bytes(make_zip({'sample.txt':'sample'}))
        self.service.access = self.service.tasks.access_factory = access.Access
        roots.return_value = []
        with self.assertRaises(access.DirectoryGrantRequired) as missing:
            self.call()
        self.assertEqual(missing.exception.directory, str(self.root))
        acl.assert_not_called()
        for path in ['/test.zip', '/vol1/../other/test.zip', 'relative/test.zip', '/vol1/test.bin']:
            with self.subTest(path=path), self.assertRaises(PermissionError) as denied:
                self.call(path=path)
            self.assertNotIsInstance(denied.exception, access.DirectoryGrantRequired)

        roots.return_value = [str(self.root)]
        acl.return_value = {}
        with self.assertRaises(PermissionError) as denied:
            self.call()
        self.assertNotIsInstance(denied.exception, access.DirectoryGrantRequired)
        acl.return_value = {str(self.source): dict(readable=True), str(self.root): dict(readable=True)}
        self.assertEqual(self.call()['entries'][0]['name'], 'sample.txt')
        with self.assertRaises(PermissionError):
            self.call('extract', dest=str(self.root))
        acl.return_value[str(self.root)]['writable'] = True
        self.extract(dest=str(self.root))
        self.assertEqual((self.root / 'sample.txt').read_text(), 'sample')

    def test_cache_lru(self):
        cache = IndexCache(self.root / 'index.db')
        for i in range(200):
            cache.load(str(i), False, lambda: i)
        self.assertEqual(cache.load('0', False, lambda: -1), 0)
        cache.load('200', False, lambda: 200)
        self.assertEqual(cache.load('1', False, lambda: -1), -1)
        self.assertEqual(cache.load('0', True, lambda: 999), 999)
        with closing(sqlite3.connect(cache.db)) as conn:
            self.assertEqual(conn.execute('select count(*) from archive_index').fetchone()[0], 200)

    def test_gateway(self):
        self.source.write_bytes(make_zip({'file':'sample'}))
        self.add_encrypted('private.txt', b'sample')
        sock = str(self.root / 'gateway.sock')

        def require_directory(path):
            raise access.DirectoryGrantRequired(os.path.dirname(path))

        self.service.access = lambda uid: require_directory if uid == 41 else allow
        with server.ThreadingUnixStreamServer(sock, server.Handler) as gateway:
            gateway.service = self.service
            for uid, status in [('',403),('bad',403),('41',403),('42',200),('43',400)]:
                with closing(http.client.HTTPConnection('localhost')) as client:
                    client.sock = socket.socket(socket.AF_UNIX)
                    client.sock.connect(sock)
                    thread = threading.Thread(target=gateway.handle_request)
                    thread.start()
                    action = 'extract' if uid == '43' else 'list?refresh=1'
                    body = dict(path=str(self.source), dest=str(self.dest))
                    client.request('POST', '/app/Unbox/api/' + action, json.dumps(body),
                                   {'X-Trim-Userid':uid, 'X-Unbox':'1'})
                    response = client.getresponse()
                    self.assertEqual(response.status, status)
                    data = json.load(response)
                    if uid == '41':
                        self.assertEqual(data['authorize_dir'], str(self.root))
                    else:
                        self.assertNotIn('authorize_dir', data)
                    if status == 200:
                        self.assertEqual(data['entries'][0]['name'], 'file')
                        self.assertTrue(data['has_encrypted'])
                    if uid == '43':
                        self.assertEqual(data['code'], 'password_required')
                        self.assertEqual(self.call('tasks', uid=43), [])
                    thread.join()

    def test_paging_and_refresh(self):
        self.source.write_bytes(make_zip({f'{i:05}.txt':b'' for i in range(10001)}))
        self.assertEqual(len(self.call()['entries']), 300)
        with patch.object(archives, 'zip_index', side_effect=ValueError('rebuilt')):
            page = self.call(offset=9900)
            self.assertEqual(page['count'], 10001)
            self.assertEqual(page['entries'][-1]['name'], '10000.txt')
            with self.assertRaisesRegex(ValueError, 'rebuilt'):
                self.call(refresh=1)

    def test_archive_folder_names(self):
        for name, expected in [('归档.V2.tar.gz', '归档.V2'), ('图集.PART01.RAR', '图集'),
                               ('Backup.zip.001', 'Backup'), ('Backup.7z.001', 'Backup'),
                               ('test.TAR.XZ', 'test'), ('data.tar.bz2', 'data'),
                               ('...zip', None), ('bad\\path.zip', None), ('.zip', None)]:
            with self.subTest(name=name):
                self.assertEqual(archives.archive_folder(dict(path='/vol1/' + name, nested=[])), expected)

    def test_extract_to_archive_folder(self):
        self.source = self.root / '项目.v2.ZIP'
        self.source.write_bytes(make_zip({'dir/a':'data', 'b':'other'}))
        self.assertEqual(self.call()['folder_name'], '项目.v2')
        target = self.dest / '项目.v2'
        result = self.extract(create_folder=True, names=['dir'], folder_name='../ignored')
        self.assertEqual(result['dest'], str(target))
        self.assertEqual((target / 'dir/a').read_text(), 'data')
        self.assertFalse((target / 'b').exists())
        self.extract(create_folder=True, policy='rename')
        self.assertEqual((target / 'dir/a (1)').read_text(), 'data')
        self.assertTrue((target / 'b').is_file())
        self.assertEqual(self.extract(create_folder=False, names=['b'])['dest'], str(self.dest))
        self.assertTrue((self.dest / 'b').is_file())

    def test_nested_archive_folder(self):
        self.source.write_bytes(make_zip({'dir/内层.zip':make_zip({'file':'nested'})}))
        nested = [dict(name='dir/内层.zip')]
        self.assertEqual(self.call(nested=nested)['folder_name'], '内层')
        self.extract(nested=nested, create_folder=True)
        self.assertEqual((self.dest / '内层/file').read_text(), 'nested')

    def test_archive_folder_rejects_unsafe_or_inaccessible_destinations(self):
        self.source.write_bytes(make_zip({'file':'test'}))
        target = self.dest / 'sample'
        with self.assertRaises(ValueError):
            self.call('extract', create_folder='../other')
        target.symlink_to(self.root)
        with self.assertRaises(SecurityError):
            self.call('extract', create_folder=True)
        target.unlink()
        target.write_text('original')
        self.extract('failed', create_folder=True, policy='overwrite')
        self.assertEqual(target.read_text(), 'original')
        target.unlink()
        target.mkdir()

        def deny_target(path, write=False):
            if path == str(target) and write:
                raise PermissionError('禁止写入子目录')

        self.service.tasks.access_factory = lambda uid: deny_target
        self.assertEqual(self.extract('failed', create_folder=True)['error'], '禁止写入子目录')
        self.assertEqual(list(target.iterdir()), [])

    def test_failed_task_removes_only_new_archive_folder(self):
        self.source.write_bytes(make_zip({'file':'test'}))
        target = self.dest / 'sample'
        with patch.object(Output, 'write', side_effect=OSError('write failed')):
            self.extract('failed', create_folder=True)
            self.assertFalse(target.exists())
            target.mkdir()
            self.extract('failed', create_folder=True)
            self.assertTrue(target.is_dir())

    def test_real_cancel_permission_and_cleanup(self):
        self.check_cancel_cleanup(create_folder=False)

    def test_cancel_rolls_back_archive_folder(self):
        self.check_cancel_cleanup(create_folder=True)

    def check_cancel_cleanup(self, create_folder):
        self.source.write_bytes(make_zip({'first':'a','next':'b'}))
        started = threading.Event()
        resume = threading.Event()
        original = Output.write

        def wait_after_first(out, *args):
            original(out, *args)
            started.set()
            resume.wait(5)

        with patch.object(Output, 'write', wait_after_first):
            task = self.call('extract', create_folder=create_folder)
            try:
                self.assertTrue(started.wait(5))
                target = self.dest / 'sample' if create_folder else self.dest
                self.assertTrue((target / 'first').is_file())
                active = self.call('tasks')[0]
                self.assertEqual(active['state'], 'running')
                with self.assertRaises(ValueError):
                    self.call('tasks/delete', **task)
                self.assertEqual(active['dest'], str(target))
                with self.assertRaisesRegex(ValueError, '已有解压任务'):
                    self.call('extract', dest=str(target))
                with self.assertRaises(ValueError):
                    self.call('cancel', uid=2, **task)
                self.call('cancel', **task)
            finally:
                resume.set()
            self.service.tasks.queue.join()
        self.assertEqual(self.call('tasks')[0]['state'], 'canceled')
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertEqual(list(self.service.tasks.tmp.iterdir()), [])

    def test_disk_full_before_writing(self):
        self.source.write_bytes(make_zip({'small':'abc'}))
        with patch('security.shutil.disk_usage') as usage:
            usage.return_value.free = 2
            self.assertIn('空间不足', self.extract('failed')['error'])
            self.assertIn('空间不足', self.extract('failed', create_folder=True)['error'])
        self.assertFalse(list(self.dest.iterdir()))

    def test_interrupted_task_and_stale_temp(self):
        data = self.root / 'restart'
        data.mkdir()
        from tasks import Tasks
        tasks = Tasks(data, self.service.cache, lambda uid: allow)
        tasks.stop()
        task = Task(1, dict(path='source', dest='dest'), ['unique-private-password'])
        task.state = 'running'
        tasks.save(task)
        (tasks.tmp / task.id).mkdir()
        restarted = Tasks(data, self.service.cache, lambda uid: allow)
        self.addCleanup(restarted.stop)
        self.assertEqual(restarted.history(1)[0]['state'], 'failed')
        self.assertFalse(list(restarted.tmp.iterdir()))
        self.assertNotIn(b'unique-private-password', tasks.db.read_bytes())

    def test_link_7z(self):
        (self.root / 'file').write_bytes(b'test')
        (self.root / 'link').symlink_to('file')
        self.source = self.root / 'links.7z'
        subprocess.run([str(SEVEN),'a','-snl','--',str(self.source),'file','link'],
                       cwd=self.root, stdout=subprocess.DEVNULL, check=True)
        self.assertEqual(len(self.extract()['warnings']), 1)
        self.assertEqual(os.listdir(self.dest), ['file'])

    def test_nested_cannot_replace_outer_source(self):
        self.source.write_bytes(make_zip({'inner.zip':make_zip({'sample.zip':'no'})}))
        before = self.source.read_bytes()
        self.extract('failed', nested=[dict(name='inner.zip')], dest=str(self.root), policy='overwrite')
        self.assertEqual(self.source.read_bytes(), before)

    def test_rollback_preserves_modified_file(self):
        file = self.dest / 'data.txt'
        file.write_text('original')
        task = Task(1, {}, [])
        output = Output(str(self.dest), 'overwrite', {}, allow, task)
        entry = dict(name=file.name, kind='file', size=3)
        output.prepare([entry])
        output.write(entry, lambda: io.BytesIO(b'new'), 3)
        file.write_text('edited in place')
        output.finish(True)
        self.assertEqual(file.read_text(), 'edited in place')
        backup, = self.dest.glob('.unbox-*.bak')
        self.assertEqual(backup.read_text(), 'original')
        self.assertIn(backup.name, task.warnings[0])

    def test_overwrite_detects_concurrent_edit(self):
        file = self.dest / 'data.txt'
        file.write_text('original')
        task = Task(1, {}, [])
        output = Output(str(self.dest), 'overwrite', {}, allow, task)
        entry = dict(name=file.name, kind='file', size=3)
        output.prepare([entry])

        def read():
            file.write_text('edited while extracting')
            return io.BytesIO(b'new')

        with self.assertRaises(SecurityError):
            output.write(entry, read, 3)
        self.assertEqual(file.read_text(), 'edited while extracting')
        self.assertEqual(os.listdir(self.dest), ['data.txt'])

    def test_worker_recovers_from_invalid_temp_path(self):
        self.source.write_bytes(make_zip({'data':'test'}))
        tasks = self.service.tasks
        with patch('tasks.validate_dest', side_effect=SecurityError('临时目录无效')):
            self.call('extract')
            tasks.queue.join()
        self.assertEqual(self.call('tasks')[0]['state'], 'failed')
        self.assertTrue(all(thread.is_alive() for thread in tasks.threads))
        self.extract()

    def test_download_waits_for_integrity_check(self):
        handler = object.__new__(server.Handler)
        handler.headers_for = lambda *args, **kwargs: setattr(handler, 'sent', True)

        @contextmanager
        def stream(payload, corrupt):
            yield io.BytesIO(payload), len(payload), 'file', 'application/octet-stream'
            if corrupt:
                raise ValueError('校验失败')

        for payload in (b'', b'tiny', b'x' * (512 << 10)):
            handler.sent = False
            handler.wfile = io.BytesIO()
            with self.assertRaisesRegex(ValueError, '校验失败'):
                handler.download(stream(payload, True))
            if handler.sent:
                self.assertLess(handler.wfile.tell(), len(payload))
            handler.sent = False
            handler.wfile = io.BytesIO()
            handler.download(stream(payload, False))
            self.assertTrue(handler.sent)
            self.assertEqual(handler.wfile.getvalue(), payload)
