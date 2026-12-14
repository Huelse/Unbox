import hashlib
import json
import os
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import closing


def index_key(path, st):
    key = os.path.realpath(path) + str(st.st_mtime) + str(st.st_size)
    return hashlib.sha1(key.encode()).hexdigest()


class IndexCache:
    def __init__(self, db):
        self.db = db
        self.lock = threading.Lock()
        self.trees = OrderedDict()
        self.entry_count = 0
        with closing(sqlite3.connect(db)) as conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS archive_index(
                key TEXT PRIMARY KEY, json BLOB, created_at INTEGER, accessed INTEGER)''')

    def tree(self, key, codec, refresh, build, decode):
        # Only immutable metadata is shared. Readers, passwords and file handles
        # belong to the request that opened the archive.
        with self.lock:
            if refresh:
                for pair in list(self.trees):
                    if pair[0] == key:
                        self.entry_count -= len(self.trees.pop(pair).entries)
            elif (key, codec) in self.trees:
                self.trees.move_to_end((key, codec))
                return self.trees[key, codec]
        tree = decode(self.load(key, refresh, build), codec)
        with self.lock:
            if (key, codec) not in self.trees:
                self.trees[key, codec] = tree
                self.entry_count += len(tree.entries)
            while len(self.trees) > 8 or self.entry_count > 150000:
                self.entry_count -= len(self.trees.popitem(last=False)[1].entries)
        return tree

    def load(self, key, refresh, build):
        if not refresh:
            with closing(sqlite3.connect(self.db)) as conn, conn:
                row = conn.execute('SELECT json FROM archive_index WHERE key=?', (key,)).fetchone()
                if row:
                    conn.execute('UPDATE archive_index SET accessed=? WHERE key=?', (time.time_ns(), key))
                    return json.loads(row[0])
        data = build()
        encoded = json.dumps(data, separators=(',', ':')).encode()
        now = time.time_ns()
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute('INSERT OR REPLACE INTO archive_index VALUES(?,?,?,?)', (key, encoded, now, now))
            conn.execute('''DELETE FROM archive_index WHERE key IN
                (SELECT key FROM archive_index ORDER BY accessed DESC LIMIT -1 OFFSET 200)''')
        return data
