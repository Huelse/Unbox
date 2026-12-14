import http.client
import json
import os
import socket
import uuid
from contextlib import closing

from archives import FORMATS
from security import directory


def trim_api(method, **params):
    data = dict(reqId=uuid.uuid4().hex, req=method, appName='Unbox', data=params)
    with closing(http.client.HTTPConnection('localhost')) as conn:
        conn.sock = socket.socket(socket.AF_UNIX)
        conn.sock.settimeout(5)
        conn.sock.connect('/var/run/trim_open_gateway_apiscope.socket')
        conn.request('POST', '/api/v1/trimapp', json.dumps(data), {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer ' + os.environ['TRIM_API_TOKEN']})
        response = conn.getresponse()
        if response.status != 200:
            raise PermissionError(f'飞牛接口 {method} 请求失败（HTTP {response.status}）')
        payload = json.load(response)
        if payload.get('code') != 0:
            raise PermissionError(f"飞牛接口 {method} 返回错误码 {payload.get('code')}")
        return payload.get('data')


def check_acl(uid, paths):
    result = {}
    for i in range(0, len(paths), 200):
        entries = trim_api('trim.file.checkUserACL', uid=uid, path=paths[i:i + 200])
        if isinstance(entries, dict):
            entries = entries.get('result')
        if not isinstance(entries, list):
            raise PermissionError('飞牛未返回有效的文件权限列表')
        for item in entries:
            if isinstance(item, dict) and isinstance(item.get('path'), str):
                result[item['path'].rstrip('/') or '/'] = item
    return result


def user_roots(uid):
    data = trim_api('trim.file.getUserAccessibleFolders', uid=uid)
    paths = data.get('paths', data.get('result')) if isinstance(data, dict) else data
    if not isinstance(paths, list):
        return []
    roots = []
    for entry in paths:
        path = entry.get('path') if isinstance(entry, dict) else entry
        if isinstance(path, str) and path.startswith('/') and not path.startswith('//') and '..' not in path.split('/'):
            path = os.path.normpath(path)
            if path != '/':
                roots.append(path)
    return roots


class DirectoryGrantRequired(PermissionError):
    def __init__(self, directory):
        super().__init__('请先在飞牛中授权压缩包所在目录')
        self.directory = directory


class Access:
    def __init__(self, uid):
        self.uid = uid
        self.roots = {os.path.normpath(p) for p in os.getenv('TRIM_DATA_ACCESSIBLE_PATHS', '').split(':')
                      if p.startswith('/') and os.path.normpath(p) != '/'}
        try:
            self.roots.update(user_roots(uid))
        except (OSError, http.client.HTTPException):
            if not self.roots:
                raise

    def __call__(self, path, write=False, replace=False):
        if not path.startswith('/') or path.startswith('//') or os.path.normpath(path) != path:
            raise PermissionError('路径无效，请重新选择')
        if not any(path == root or path.startswith(root + '/') for root in self.roots):
            parent = os.path.dirname(path)
            if not write and parent != '/' and path.lower().endswith(FORMATS):
                raise DirectoryGrantRequired(parent)
            raise PermissionError('请先在飞牛中授权此目录')
        rights = check_acl(self.uid, [path]).get(path, {})
        if (not rights.get('readable') or write and not rights.get('writable')
                or replace and not rights.get('deletable')):
            raise PermissionError('当前用户没有所需的文件或目录权限')

    def browse(self, path):
        items = {}
        parent = ''
        if path:
            self(path)
            if path not in self.roots:
                parent = os.path.dirname(path)
            with directory(path) as fd:
                listing = os.open('.', os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
                try:
                    with os.scandir(listing) as entries:
                        for item in entries:
                            if os.fsencode(item.name).decode(errors='ignore') != item.name:
                                continue
                            folder = item.is_dir(follow_symlinks=False)
                            if folder or (item.name.lower().endswith(FORMATS)
                                          and item.is_file(follow_symlinks=False)):
                                items[os.path.join(path, item.name)] = folder
                finally:
                    os.close(listing)
        else:
            items = dict.fromkeys(self.roots, True)
        rights = check_acl(self.uid, list(items))
        rows = [dict(path=p, dir=d) for p, d in items.items() if rights.get(p, {}).get('readable')]
        return dict(parent=parent, entries=sorted(rows, key=lambda r: (not r['dir'], r['path'].casefold())))
