import json
import logging
import os
import queue
import re
import shutil
import sqlite3
import threading
import time
import uuid
from contextlib import closing

from archives import open_archive
from security import BombSuspected, Output, validate_dest


class Canceled(Exception):
    pass


class Task:
    def __init__(self, uid, params, passwords):
        self.uid, self.params, self.passwords = uid, params, passwords
        self.id = uuid.uuid4().hex
        self.state = 'pending'
        self.error = ''
        self.created = time.time()
        self.warnings = []
        self.processed = self.written = self.total = 0
        self.event = threading.Event()
        self.lock = threading.Lock()
        self.proc = None

    def snapshot(self):
        return dict(id=self.id, path=self.params['path'], dest=self.params['dest'],
                    state=self.state, created=self.created, processed=self.processed,
                    total=self.total, error=self.error, warnings=self.warnings[:])

    def warn(self, message):
        if len(self.warnings) < 100:
            self.warnings.append(message)

    def check(self):
        if self.event.is_set():
            raise Canceled()

    def cancel(self):
        with self.lock:
            if self.state in ('pending', 'running'):
                self.event.set()
                if self.proc:
                    self.proc.terminate()

    def attach(self, proc):
        with self.lock:
            self.check()
            self.proc = proc

    def detach(self, proc):
        with self.lock:
            if self.proc is proc:
                self.proc = None

    def run(self, access, cache, temp):
        self.check()
        dest = self.params['dest']
        with open_archive(self.params, self.passwords, access, cache, temp, self) as archive:
            items = archive.tree.select(self.params['names'])
            output = Output(dest, self.params['policy'], archive.source_paths, access, self)
            try:
                output.prepare(items, create_folder=self.params['create_folder'])
                for item in items:
                    self.check()
                    if item['kind'] != 'link':
                        output.write(item, lambda: archive.read(item, self, dest), archive.compressed)
                with self.lock:
                    self.check()
                    self.state = 'done'
            finally:
                output.finish(self.state != 'done')


class Tasks:
    def __init__(self, data, cache, access_factory, workers=2):
        self.db = data / 'tasks.db'
        self.tmp = data.resolve() / 'tmp'
        if self.tmp.is_symlink():
            raise ValueError('临时目录不能是符号链接')
        self.tmp.mkdir(exist_ok=True, mode=0o700)
        for path in self.tmp.iterdir():
            if re.fullmatch('[a-f0-9]{32}', path.name) and path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
        self.cache, self.access_factory = cache, access_factory
        self.lock = threading.Lock()
        self.active = {}
        self.queue = queue.Queue()
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS tasks(
                id TEXT PRIMARY KEY, uid INTEGER, params TEXT, created REAL, updated REAL, result TEXT)''')
            conn.execute('CREATE INDEX IF NOT EXISTS tasks_uid_created ON tasks(uid, created DESC)')
            for key, result in conn.execute('SELECT id,result FROM tasks'):
                row = json.loads(result)
                if row['state'] in ('pending', 'running'):
                    row.update(state='failed', error='服务意外中断，请检查目标目录')
                    conn.execute('UPDATE tasks SET result=?, updated=? WHERE id=?',
                                 (json.dumps(row), time.time(), key))
        self.threads = [threading.Thread(target=self.worker, daemon=True) for _ in range(workers)]
        for thread in self.threads:
            thread.start()

    def save(self, task):
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute('INSERT OR REPLACE INTO tasks VALUES(?,?,?,?,?,?)',
                         (task.id, task.uid, json.dumps(task.params), task.created,
                          time.time(), json.dumps(task.snapshot())))

    def submit(self, uid, params, passwords):
        task = Task(uid, params, passwords)
        with self.lock:
            for other in self.active.values():
                a, b = params['dest'], other.params['dest']
                if os.path.commonpath([a, b]) in (a, b):
                    raise ValueError('该目录已有解压任务，请等待完成')
            self.save(task)
            self.active[task.id] = task
            self.queue.put(task)
        return dict(id=task.id)

    def history(self, uid):
        with self.lock, closing(sqlite3.connect(self.db)) as conn:
            rows = conn.execute('SELECT id,result FROM tasks WHERE uid=? ORDER BY created DESC LIMIT 100', (uid,))
            return [self.active[key].snapshot() if key in self.active else json.loads(data) for key, data in rows]

    def delete(self, uid, key):
        with self.lock, closing(sqlite3.connect(self.db)) as conn, conn:
            if key in self.active or not conn.execute(
                    'DELETE FROM tasks WHERE id=? AND uid=?', (key, uid)).rowcount:
                raise ValueError('任务不存在或尚未结束')

    def cancel(self, uid, key):
        with self.lock:
            task = self.active.get(key)
            if not task or task.uid != uid:
                raise ValueError('任务不存在或已完成')
            task.cancel()

    def worker(self):
        while True:
            task = self.queue.get()
            if task is None:
                self.queue.task_done()
                return
            temp = None
            try:
                task.check()
                task.state = 'running'
                self.save(task)
                path = validate_dest(task.id, self.tmp)
                os.mkdir(path, 0o700)
                temp = path
                task.run(self.access_factory(task.uid), self.cache, temp)
            except BombSuspected as exc:
                task.state, task.error = 'bomb_suspected', str(exc)
            except Exception as exc:
                if task.event.is_set():
                    task.state = 'canceled'
                else:
                    task.state = 'failed'
                    task.error = (str(exc) if isinstance(exc, (ValueError, PermissionError))
                                  else '解压失败，请检查文件、密码、空间和目录权限')
            finally:
                task.passwords = None
                if temp is not None:
                    shutil.rmtree(temp, ignore_errors=True)
                with self.lock:
                    try:
                        self.save(task)
                    except sqlite3.Error:
                        logging.error('无法保存任务状态 %s', task.id)
                    del self.active[task.id]
                self.queue.task_done()
                del task

    def stop(self):
        with self.lock:
            for task in self.active.values():
                task.cancel()
        for _ in self.threads:
            self.queue.put(None)
        for thread in self.threads:
            thread.join()
