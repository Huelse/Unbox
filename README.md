# Unbox — fnOS 压缩包预览解压工具

> 本文档是完整的实现规格说明，供 Agent 直接读取并按阶段实施。

- **应用英文名 / appname**：`Unbox`（fpk manifest 中的 appname）

---

## 1. 项目概述

为 fnOS（飞牛OS，基于 Debian 12 定制的 NAS 系统）开发一个 Web 应用，功能：

1. **在线预览**压缩包内部目录结构（不落盘、懒加载、支持超大包）
2. **文件级预览**：不解压整包，流式取出单个文件在线查看（文本/图片）
3. **选择性解压**：整包或勾选部分条目，异步任务解压到 NAS 指定目录
4. **中文乱码治理**：自动探测 GBK/Big5 等编码的 zip 文件名，支持手动切换
5. **加密包 / 分卷包 / 嵌套包**支持
6. 最终打包为 fnOS 的 `.fpk` 应用包，通过应用中心分发

参考项目（架构范本）：`https://github.com/Huelse/HashFile`（app/server/server.py）
— 该项目证明了 fnOS 应用可用「纯 Python 标准库 + subprocess」模式运行。

飞牛OS官方文档索引[llms.txt](https://developer.fnnas.com/llms.txt) 

---

## 2. 环境约束（实测确认，不得违反）

| 项 | 实测值 | 结论 |
|---|---|---|
| 系统 | fnOS（Debian 12 bookworm 定制） | 按 Debian 12 假设 |
| Python | 3.11.2（系统自带，未魔改） | 只用标准库，禁止 pip 安装 |
| pip 环境 | PEP 668 externally-managed | 禁止 `pip install` 到系统环境 |
| 已确认存在的命令 | `unzip` `zip` `unrar` `tar` | 可作为 fallback 使用 |
| 不存在 | 任何 Web 框架（无 FastAPI/flask/uvicorn） | 用 `http.server` 标准库 |
| tarfile 安全过滤器 | 3.11.2 **可能没有** PEP 706 (`filter='data'`) | 安全校验必须自己实现，见 §4 |
| zipfile AES 支持 | 标准库不支持 AES 加密 zip | AES zip 走 7zz 兜底 |
| 可选运行时 | 应用中心提供 `python312` 应用包，FPK 可声明依赖 | 见 §2.1，**推荐依赖它** |

### 硬性规则（每次编码前自检）

1. **零第三方 Python 依赖**。只允许 Python 3.11 标准库。不写 requirements.txt。
2. **不调用 apt / pip**。所有额外二进制随 fpk 自带。
3. **7zz 使用自带的静态二进制**（官方 7-Zip Linux 版中的 `7zzs`，改名为 `bin/7zz` 打入包内），x86_64 与 arm64 各备一份，构建时按架构选择。
4. subprocess 一律 `subprocess.run/Popen` 传参数列表，**永远不用 `shell=True`**；文件路径参数前加 `--` 防止被当作选项解析。
5. 所有解压写盘操作必须先经过 §4 的安全校验层，无例外。
6. 用户身份只信任 fnOS 网关注入的 `X-Trim-Userid` 请求头。
7. 密码只存内存（会话级 dict），禁止写盘、写日志、写 SQLite。

## 3. 编码探测（encoding.py，纯标准库）

zip 文件名乱码是核心卖点，实现要求：

1. 从 `ZipInfo` 判断 UTF-8 flag（`zinfo.flag_bits & 0x800`）：有 flag 直接按 UTF-8。
2. 无 flag 时，收集**全部**条目的原始文件名字节（`zipfile` 内部按 cp437 解码过，需还原：`name.encode('cp437')` 取回原始字节）。
3. 依次尝试候选编码 `["utf-8", "gbk", "big5", "shift_jis", "cp866"]` 对合并后的字节整体 decode，无异常者按优先级取第一个；均失败则 `errors='replace'` 按 GBK。
4. 不引入 chardet（系统里的属系统包不可依赖，且违反零依赖原则）；上述启发式对 NAS 场景（中文为主）足够。
5. API 返回 `encoding_detected` 字段；用户在 UI 切换编码时，list 接口带 `encoding=` 参数重新渲染，解压时同样按该编码落盘文件名。

---

## 4. 安全校验层（security.py，最高优先级实现）

**所有写盘路径必须过 `validate_dest(entry_path, dest_dir)`：**

```python
def validate_dest(entry_name: str, dest_dir: str) -> str:
    """返回校验后的绝对落盘路径，非法则抛 SecurityError"""
    # 1. 拒绝绝对路径、Windows 盘符、空名
    # 2. 逐段处理: 拒绝 '..'；剥离前导 '/'
    # 3. os.path.realpath(join(dest, cleaned)) 必须以 realpath(dest)+os.sep 开头
```

其余规则：

- **symlink/hardlink**：tar/7z 条目类型为链接的，默认跳过并记录到任务警告列表（不失败整个任务）。
- **炸弹防护**：
  - 任务开始前：`sum(声明解压大小)` 对比 `shutil.disk_usage(dest).free`，不足直接拒绝；
  - 进行中：每写 64MB 检查一次实际累计写出量，若 `实际/压缩包大小 > 200` 且已写出 > 1GB → 中止、清理、任务标记 `bomb_suspected`；
  - 嵌套预览深度 ≤ 3。
- **7zz/unrar 子进程**：`preexec_fn` 中 `os.nice(10)`；设置 `timeout`（列目录 120s，解压不设总超时但受取消控制）。
- **临时区**：`DATA_DIR/tmp/<task_id>/`，任务结束（含失败/取消）finally 清理；启动时清扫遗留。
- **tarfile**：存在 `tarfile.data_filter` 时叠加 `filter='data'`，但自研校验永远执行（不依赖系统补丁状态）。

---

## 5. 任务系统（tasks.py）

- `threading` + `queue.Queue`，worker 数默认 2（可配置），避免打满机械盘 IO。
- Task 状态机：`pending → running → done | failed | canceled | bomb_suspected`。
- 进度来源：zipfile/tarfile 引擎按已处理字节自行累计；7zz 解析 `-bsp1` 百分比；unrar 按条目数估算。
- 取消：内存 Event 标志（进程内引擎每条目检查）+ 子进程 `terminate()`；取消后删除本任务已写出的文件（记录已写文件清单用于回滚）。
- 任务元数据落 SQLite（uid、路径、参数、状态、错误、时间），密码不落库。
- 冲突策略实现：`skip` 存在即跳过；`overwrite` 覆盖；`rename` 追加 ` (1)` 序号。

## 6. 缓存（cache.py）

- SQLite 表 `archive_index(key TEXT PRIMARY KEY, json BLOB, created_at)`；
- key = `sha1(realpath + str(mtime) + str(size))`；
- 命中直接返回缓存树；容量上限 200 条 LRU 淘汰；
- 提供 `?refresh=1` 强制重建。

## 7. 前端

- 无构建依赖优先：原生 ES Module + 少量手写组件即可（也可用 Vite 构建后只提交 dist 产物到 static/）。
- 飞牛官方前端SDK: [@trimjs/web-app](https://www.npmjs.com/package/@trimjs/web-app)
- 页面：① 压缩包打开页（支持 `?path=` 直达）——左侧树/面包屑 + 条目表格 + 工具栏（解压/下载/编码切换/密码）；② 任务面板（轮询进度条、取消、历史）；③ 目录选择器弹窗（走 /api/fs/list）。
- 文本预览用 `<pre>` + 简单高亮即可；图片直接 `<img src="preview接口">`。
- 中文界面。

## 8. 首版使用与构建

### 安装与操作

从 `dist/` 选择符合 NAS CPU 架构的 `Unbox-x86_64.fpk` 或 `Unbox-arm64.fpk`，通过应用中心手动安装。当前 manifest 沿用 BatchRename 的最低系统版本 1.2.0401，使用系统 `/usr/bin/python3`。

1. 在飞牛文件管理器中选择用 Unbox 打开压缩包，或使用直达链接，例如 `/app/Unbox/?path=%2Fvol1%2Fdocs%2Fexample.zip`。如果所在目录尚未授权，Unbox 会申请该目录的个人授权，确认后自动打开原文件。独立浏览器需点击「前往飞牛授权」并允许弹窗。也可从 Unbox 首页点击「选择压缩包」浏览已授权目录或授权新目录。
2. 打开大包时，按钮会显示「正在读取」和本次等待时长（分、秒）。进入目录后，点击文件名预览，点击文件夹进入子目录。可用面包屑返回外层压缩包。中文文件名显示异常时切换「自动」旁的编码下拉框。更换编码或刷新会清空勾选。
3. 选择文件或目录后点击「解压所选」。勾选可跨目录、跨页保留，表头复选框只操作当前页。不勾选时「全部解压」作用于当前压缩包的全部内容，包括其他目录。默认解压到源包所在目录，跳过同名文件。目录授权后仍需当前用户有写权限，只读目录请另选解压位置。
4. 可勾选「新建与压缩包同名的文件夹」，确认预览路径后再开始解压。例如 `资料.tar.gz` 会解压到所选目录下的 `资料/`。同名目录已存在时会复用，目录内的同名文件按所选冲突策略处理。嵌套包使用当前打开的压缩包名称。
5. 带锁的文件或目录包含加密内容。解压范围内有加密文件时，请在「解压密码」中输入密码，再点击「开始解压」。已有会话密码时可留空沿用，也可输入新密码替换。缺少密码时不会创建任务，密码是否正确在实际读取加密文件时验证。
6. 通过「解压任务」查看进度、警告和本人最近 100 个任务，或取消正在执行的任务。在飞牛桌面或客户端内，点击已完成任务右下角的「打开目标目录」即可在文件管理器中查看解压结果。对同一目录及其子目录的并发写入会被拒绝。可通过环境变量 `UNBOX_WORKERS` 设置 1 至 8 个工作线程，默认 2 个。

### 实现范围与限制

- 支持 ZIP、7z、RAR、TAR 及 gzip、bzip2、xz 压缩的 TAR。分卷放在同一目录，选择 `.7z.001`、`.zip.001`、首个 `.part01.rar` 或与 `.z01` 配套的 `.zip`。每卷独立检查读取权限。
- 目录每页 300 项。首次打开需要扫描元数据，内存消耗随条目数增加。普通单卷的索引保存到 `TRIM_PKGVAR/index.db`，最近使用的目录树也缓存在内存中。带密码、嵌套和多卷请求绕过索引缓存。任务执行时重新读包和校验权限。
- 文本预览上限 2 MiB，图片 20 MiB。超出时可流式下载单个文件。嵌套包用 Linux memfd 读取，每层最多 64 MiB，最多三层。密码仅保留在服务内存，按用户、页面会话和压缩包隔离，30 分钟后过期。
- AES ZIP、7z、RAR 及分卷由随包的 [7-Zip](7-zip/README.md) 处理。7zz 使用 `-so` 将单个文件交给 Python 校验并写出，不能同时用 `-bsp1` 向标准输出打印进度。任务按实际处理字节统计，跳过的同名文件也计为已处理。固实压缩包逐文件读取可能较慢。
- 临时输出和覆盖前的备份使用目标目录内的 `.unbox-*` 文件，要求目标文件系统支持硬链接。任务失败或取消时尝试回滚。断电或强制退出无法保证回滚，重启后会将中断的任务标记为失败，请核对目标目录和残留备份。任务历史位于 `TRIM_PKGVAR/tasks.db`。
- 服务仅监听 `app.sock`，通过飞牛网关访问。沿用 BatchRename 的 `@trimjs/web-app` 0.7.0 浏览器模块和授权回调。后端按用户查询个人授权，并兼容 `TRIM_DATA_ACCESSIBLE_PATHS`。目录与文件 ACL 不满足要求时拒绝操作。

### 本地验证

Linux 工作区需要 Git LFS、Python 3.11+、Node.js 和 fnpack。Node.js 仅用于前端语法检查。先确认 Git LFS 已检出两份 `.7zzs` 与 PNG 文件。构建脚本校验二进制摘要、设置 manifest 的平台值，并在独立暂存目录调用 fnpack。请使用脚本构建，直接在项目根目录运行 fnpack 不会选择对应的 7zz。

```sh
python3 -B -m unittest discover -s tests -v
node --check app/www/app.js
node --check app/www/picker.js
scripts/build.sh x86_64
scripts/build.sh arm64
python3 -B scripts/verify.py
```

测试使用临时目录和本地 Unix Socket。构建产物为未签名测试包。发布前仍需在 fnOS 真机验证个人授权、独立浏览器回调、多用户 ACL、解压后的文件权限、RAR 分卷及 ARM64 运行情况，并完成应用签名。
