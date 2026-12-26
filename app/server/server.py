"""fnOS gateway endpoint. Only the gateway supplies the UID."""
import json
import mimetypes
import os
import secrets
import signal
import tarfile
import threading
import time
import zipfile
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingUnixStreamServer
from urllib.parse import parse_qs, quote, urlsplit

from access import Access, DirectoryGrantRequired
from archives import PASSWORD_ERROR, PasswordRequired, archive_folder, open_archive
from cache import IndexCache
from security import validate_dest
from tasks import Tasks

APP = Path(__file__).resolve().parents[1]
PREFIX = '/app/Unbox'
STATIC = ('index.html', 'style.css', 'app.js', 'logo.svg', 'picker.js',
          'auth-callback.html', 'vendor/trim-web-app.js')
IMAGES = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
          '.webp': 'image/webp', '.gif': 'image/gif', '.bmp': 'image/bmp'}


def string(value):
    if not isinstance(value, str) or '\0' in value or len(value) > 4096:
        raise ValueError('参数无效')
    value.encode()
    return value


def parameters(data):
    path = string(data.get('path'))
    nested = data.get('nested', [])
    if not isinstance(nested, list) or len(nested) > 3 or not all(isinstance(e, dict) for e in nested):
        raise ValueError('最多打开三层嵌套压缩包')
    chain = [dict(name=string(e.get('name')), encoding=string(e.get('encoding', ''))) for e in nested]
    return dict(path=path, nested=chain, encoding=string(data.get('encoding', '')),
                refresh=data.get('refresh') in (1, '1', True))


class Service:
    def __init__(self, data, access=Access, workers=2):
        self.cache = IndexCache(data / 'index.db')
        self.access = access
        self.tasks = Tasks(data, self.cache, access, workers)
        self.lock = threading.Lock()
        self.secrets = {}
        self.tickets = {}

    def expire(self):
        now = time.monotonic()
        with self.lock:
            for mapping in (self.secrets, self.tickets):
                for key in [k for k, (expiry, _) in mapping.items() if expiry <= now]:
                    del mapping[key]

    def passwords(self, uid, params, data):
        session = string(data.get('session', ''))
        names = tuple(e['name'] for e in params['nested'])
        keys = [(uid, session, params['path'], names[:i]) for i in range(len(names) + 1)]
        with self.lock:
            if 'password' in data:
                password = string(data['password'])
                depth = data.get('password_depth', len(names))
                if type(depth) is not int or not 0 <= depth <= len(names):
                    raise ValueError('压缩包层级无效')
                if not session or '\r' in password or '\n' in password:
                    raise ValueError('密码或会话无效')
                if password:
                    self.secrets[keys[depth]] = (time.monotonic() + 1800, password)
                else:
                    self.secrets.pop(keys[depth], None)
            return [self.secrets.get(k, (0, ''))[1] for k in keys]

    def dispatch(self, uid, action, data):
        self.expire()
        if action == 'tasks':
            return self.tasks.history(uid)
        if action == 'tasks/delete':
            self.tasks.delete(uid, string(data.get('id')))
            return {}
        if action == 'cancel':
            self.tasks.cancel(uid, string(data.get('id')))
            return {}
        access = self.access(uid)
        if action == 'fs/list':
            return access.browse(string(data.get('path', '')))
        params = parameters(data)
        passwords = self.passwords(uid, params, data)
        if action == 'extract':
            dest = string(data.get('dest'))
            access(dest, True)
            names = data.get('names', [])
            policy = data.get('policy', 'skip')
            create_folder = data.get('create_folder', False)
            if type(create_folder) is not bool:
                raise ValueError('新建文件夹选项无效')
            if not isinstance(names, list) or policy not in ('skip', 'rename', 'overwrite'):
                raise ValueError('选择或冲突策略无效')
            if create_folder:
                folder = archive_folder(params)
                if not folder:
                    raise ValueError('压缩包名称不能用作文件夹名')
                dest = validate_dest(folder, dest)
            names = [string(n) for n in names]
            # Reuse the listing for this check. The worker always opens a fresh index.
            if all(passwords):
                access(params['path'])
            else:
                with open_archive(params, passwords, access, self.cache, self.tasks.tmp) as archive:
                    if not passwords[-1] and any(archive.tree.requires_password(n) for n in names or ['']):
                        raise PasswordRequired()
            params.update(dest=dest, create_folder=create_folder, policy=policy,
                          names=names, refresh=True)
            return self.tasks.submit(uid, params, passwords)
        if action == 'download':
            name = string(data.get('name'))
            with open_archive(params, passwords, access, self.cache, self.tasks.tmp) as archive:
                if archive.tree.member(name)['encrypted'] and not passwords[-1]:
                    raise PasswordRequired()
            key = secrets.token_urlsafe(24)
            with self.lock:
                self.tickets[uid, key] = (time.monotonic() + 60, (params, passwords, name))
            return dict(url=PREFIX + '/api/download/' + key)
        if action == 'list':
            offset = data.get('offset', 0)
            if type(offset) is not int or offset < 0:
                raise ValueError('分页位置无效')
            with open_archive(params, passwords, access, self.cache, self.tasks.tmp) as archive:
                page = archive.tree.page(string(data.get('folder', '')), offset, archive.compressed)
                page['folder_name'] = archive_folder(params)
                page['password_set'] = bool(passwords[-1])
                return page
        raise ValueError('未知操作')

    @contextmanager
    def stream(self, uid, data=None, ticket=None):
        self.expire()
        if ticket is not None:
            with self.lock:
                item = self.tickets.pop((uid, ticket), None)
            if not item:
                raise PermissionError('下载链接无效或已过期')
            params, passwords, name = item[1]
        else:
            params = parameters(data)
            passwords = self.passwords(uid, params, data)
            name = string(data.get('name'))
        with open_archive(params, passwords, self.access(uid), self.cache, self.tasks.tmp) as archive:
            entry = archive.tree.member(name)
            mime = IMAGES.get(Path(name).suffix.lower(), 'text/plain')
            if not ticket and entry['size'] > ((20 if mime != 'text/plain' else 2) << 20):
                raise ValueError('文件过大，请下载后查看')
            with archive.read(entry) as src:
                yield src, entry['size'], name, mime


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def address_string(self):
        return 'gateway'

    def log_message(self, *args):
        # Do not retain paths, SDK callback data, tickets or user-supplied input.
        pass

    def headers_for(self, size, mime, status=200, download=None):
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(size))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        if download:
            self.send_header('Content-Disposition', "attachment; filename*=UTF-8''" + quote(Path(download).name))
        self.end_headers()
        self.sent = True

    def respond(self, data, status=200, mime='application/json'):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.headers_for(len(body), mime + '; charset=utf-8', status)
        self.wfile.write(body)

    def do_GET(self):
        self.handle_route(False)

    def do_POST(self):
        self.handle_route(True)

    def download(self, stream):
        # 7zz reports integrity failures when the reader closes. Hold the final
        # chunk until then so a failed stream cannot satisfy Content-Length.
        with stream as (src, length, name, _):
            remaining = length
            while True:
                chunk = src.read(min(remaining + 1, 256 << 10))
                if len(chunk) > remaining or (not chunk and remaining):
                    raise ValueError(PASSWORD_ERROR)
                remaining -= len(chunk)
                if not remaining:
                    if src.read(1):
                        raise ValueError(PASSWORD_ERROR)
                    break
                if not self.sent:
                    self.headers_for(length, 'application/octet-stream', download=name)
                self.wfile.write(chunk)
        if not self.sent:
            self.headers_for(length, 'application/octet-stream', download=name)
        self.wfile.write(chunk)

    def handle_route(self, post):
        self.sent = False
        try:
            url = urlsplit(self.path)
            route = url.path.removeprefix(PREFIX + '/')
            if not post and url.path in (PREFIX, PREFIX + '/'):
                route = 'index.html'
            if not post and route in STATIC:
                return self.respond((APP / 'www' / route).read_bytes(), mime=mimetypes.guess_type(route)[0])
            if not url.path.startswith(PREFIX + '/api/'):
                return self.respond(dict(error='未找到'), 404)
            uid = self.headers.get('X-Trim-Userid', '')
            if not uid.isdecimal() or len(uid) > 18 or (post and self.headers.get('X-Unbox') != '1'):
                raise PermissionError('需要通过飞牛网关登录')
            service = self.server.service
            action = route[4:]
            uid = int(uid)
            if post:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 8 << 20:
                    raise ValueError('请求大小无效')
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, dict):
                    raise ValueError('请求格式无效')
                query = parse_qs(url.query)
                for key in ('encoding', 'refresh'):
                    if key in query:
                        data[key] = query[key][0]
                if action != 'preview':
                    return self.respond(service.dispatch(uid, action, data))
                stream = service.stream(uid, data=data)
            elif action.startswith('download/'):
                return self.download(service.stream(uid, ticket=action[9:]))
            else:
                return self.respond(dict(error='请求方法无效'), 405)
            with stream as (src, length, _, mime):
                body = src.read(length + 1)
                if len(body) != length:
                    raise ValueError(PASSWORD_ERROR)
            self.respond(body, mime=mime)
        except DirectoryGrantRequired as exc:
            return self.respond(dict(error=str(exc), authorize_dir=exc.directory), 403)
        except PermissionError as exc:
            status, message = 403, str(exc) if not exc.errno else '目录权限不足'
        except (zipfile.BadZipFile, tarfile.TarError, UnicodeError):
            status, message = 400, PASSWORD_ERROR
        except PasswordRequired as exc:
            if not self.sent:
                return self.respond(dict(error=str(exc), code='password_required', password_depth=exc.depth), 400)
            return
        except ValueError as exc:
            status, message = 400, str(exc)
        except Exception:
            status, message = 409, '操作失败，请检查压缩包、目录及飞牛授权'
        if not self.sent:
            self.respond(dict(error=message), status)


def main():
    path = APP / 'app.sock'
    workers = max(1, min(8, int(os.getenv('UNBOX_WORKERS', '2'))))
    service = Service(Path(os.environ['TRIM_PKGVAR']), workers=workers)
    stopping = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    with ThreadingUnixStreamServer(str(path), Handler) as server:
        server.service = service
        os.chmod(path, 0o666)
        server.timeout = 0.5
        while not stopping.is_set():
            server.handle_request()
            service.expire()
    service.tasks.stop()


if __name__ == '__main__':
    main()
