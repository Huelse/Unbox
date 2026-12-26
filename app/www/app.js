import {authorize, authorizeDirectory, picker} from './picker.js'

const $ = id => document.getElementById(id)
const last = path => path.split('/').at(-1)
const archiveName = (request, depth) => last(depth ? request.nested[depth - 1].name : request.path)
const parentOf = path => path.slice(0, Math.max(0, path.lastIndexOf('/')))
const session = Array.from(crypto.getRandomValues(new Uint8Array(24))).join('-')
const paths = {
  folder:'M3 6a2 2 0 0 1 2-2h5l3 3h6a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z M3 10h18',
  tasks:'M10 6h11M10 12h11M10 18h11M3 6l1 1 2-2M3 12l1 1 2-2M3 18l1 1 2-2',
  file:'M5 3h9l5 5v13H5Z M14 3v6h5 M9 13h6m-6 4h4',
  image:'M3 4h18v16H3Z M3 16l5-5 5 5 3-3 5 5 M15 9h1',
  download:'M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4',
  box:'M3 8l9-5 9 5v9l-9 5-9-5Z M3 8l9 5 9-5m-9 5v9M8 5l9 5',
  lock:'M5 10h14v11H5Z M8 10V7a4 4 0 0 1 8 0v3m-4 5v2',
  refresh:'M20 10a8 8 0 1 0-1 7M20 4v6h-6',
  up:'M12 21V4m-7 7 7-7 7 7'
}
function node(tag, text, cls) {
  const element = document.createElement(tag)
  if (text !== undefined) element.textContent = text
  if (cls) element.className = cls
  return element
}
function icon(name, element = node('i')) {
  element.dataset.icon = name
  element.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="' + paths[name] + '"/></svg>'
  return element
}
document.querySelectorAll('[data-icon]').forEach(el => icon(el.dataset.icon, el))
document.querySelectorAll('[data-close]').forEach(el => el.onclick = () => el.closest('dialog').close())
function button(text, action, cls) {
  const el = node('button', text, cls)
  el.onclick = action
  return el
}
function size(bytes) {
  const units = ['B','KB','MB','GB','TB','PB']
  let i = 0
  while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++ }
  return Number(bytes.toFixed(i ? 1 : 0)) + ' ' + units[i]
}

let hideToast
function toast(message) {
  const el = $('toast')
  el.textContent = message
  el.showPopover?.()
  clearTimeout(hideToast)
  hideToast = setTimeout(() => { el.hidePopover?.(); el.textContent = '' }, 4500)
}
async function api(action, data = {}) {
  const res = await fetch('api/' + action, {method:'POST', headers:{
    'Content-Type':'application/json', 'X-Unbox':'1'
  }, body:JSON.stringify({...data, session})})
  if (res.ok && action === 'preview') return res.blob()
  const result = await res.json().catch(() => { throw Error('飞牛服务连接失败') })
  if (!res.ok) {
    const error = Error(result.error)
    error.code = result.code
    error.passwordDepth = result.password_depth
    if (res.status === 403) error.authorizeDir = result.authorize_dir
    throw error
  }
  return result
}

let current = {path:'', nested:[], encoding:'', folder:'', offset:0}
let page, revision = 0
const folders = new Set()
// Keep encryption flags even when selected rows are on another page.
const selected = new Map()
function load(changes = {}, reset = false) {
  return openPage({...current, ...changes}, reset)
}
let loadingTimer
function setLoading(name) {
  clearInterval(loadingTimer)
  const busy = Boolean(name)
  $('workspace').inert = busy
  $('start').disabled = $('open').disabled = busy
  $('formats').hidden = busy
  $('loadingName').hidden = !busy
  if (!busy) {
    for (const id of ['start','open']) {
      const button = $(id)
      button.removeAttribute('aria-busy')
      button.querySelector('span').textContent = id === 'start' ? '选择压缩包' : '打开压缩包'
      button.querySelector('.elapsed').textContent = ''
    }
    $('loadingName').textContent = ''
    return
  }
  const start = performance.now()
  const button = $('home').hidden ? $('open') : $('start')
  const timer = button.querySelector('.elapsed')
  const tick = () => {
    const seconds = Math.floor((performance.now() - start) / 1000)
    const elapsed = [Math.floor(seconds / 60), seconds % 60].map(n => String(n).padStart(2, '0')).join(':')
    if (timer.textContent === elapsed) return
    timer.textContent = elapsed
    button.setAttribute('aria-busy', 'true')
    button.querySelector('span').textContent = '正在读取'
  }
  $('loadingName').textContent = name
  if (!$('home').hidden) tick()
  // Fast cached directory changes should not flash the header spinner.
  loadingTimer = setInterval(tick, 250)
}
function confirmDirectory(path) {
  const dialog = $('grant')
  $('grantPath').textContent = path
  return new Promise(resolve => {
    dialog.onclose = () => resolve(false)
    $('grantConfirm').onclick = () => {
      dialog.close()
      resolve(true)
    }
    dialog.showModal()
  })
}
async function listArchive(request, version) {
  try {
    return await api('list', request)
  } catch (err) {
    const parent = parentOf(request.path)
    if (version !== revision || !parent || err.authorizeDir !== parent) throw err
    if (!await authorizeDirectory(parent, confirmDirectory)) throw Error('未授权压缩包所在目录')
    // Re-read grants and ACLs once on the server, even after SDK success.
    if (version === revision) return api('list', request)
  }
}
async function openPage(request, reset) {
  const version = ++revision
  setLoading(last(request.nested.at(-1)?.name || request.path))
  try {
    const result = await listArchive(request, version)
    if (version !== revision) return
    const {path, nested, folder, offset, encoding} = request
    current = {path, nested, folder, offset, encoding}
    page = result
    if (reset) { selected.clear(); folders.clear() }
    folders.add('')
    folders.add(folder)
    for (const row of page.entries) if (row.kind === 'dir') folders.add(row.name)
    $('title').textContent = last(nested.at(-1)?.name || path)
    $('title').title = path
    $('home').hidden = true
    $('workspace').hidden = $('open').hidden = false
    $('password').classList.toggle('encrypted', page.has_encrypted)
    $('password').title = page.has_encrypted ? '此压缩包包含加密文件，点击设置或更改密码' : ''
    $('encoding').value = encoding
    $('encoding').disabled = !page.encoding_detected
    $('encoding').options[0].text = page.encoding_detected ? '自动 · ' + page.encoding_detected.toUpperCase() : '默认编码'
    draw()
  } catch (err) {
    if (version !== revision) return
    if (err.message.includes('密码')) askPassword(request, reset, err.message, err.passwordDepth)
    else toast(err.message)
  } finally {
    if (version === revision) {
      setLoading(null)
      $('encoding').value = current.encoding
    }
  }
}
function navigate(folder) { load({folder, offset:0}) }
function isArchive(name) { return /\.(zip|rar|7z|tar|tar\.(gz|bz2|xz)|tgz|tbz2|txz)$/i.test(name) }
function typeIcon(row) {
  if (row.kind === 'dir') return 'folder'
  if (isArchive(row.name)) return 'box'
  return /\.(jpe?g|png|gif|bmp|webp)$/i.test(row.name) ? 'image' : 'file'
}
function enter(row) {
  if (row.kind === 'dir') return navigate(row.name)
  if (!isArchive(row.name)) return preview(row.name)
  const nested = [...current.nested, {name:row.name, encoding:current.encoding}]
  load({nested, encoding:'', folder:'', offset:0}, true)
}
function draw() {
  const {folder, offset, nested, path} = current
  const tree = $('tree')
  tree.replaceChildren()
  for (const f of [...folders].sort()) {
    const item = button('', () => navigate(f), f === folder ? 'selected' : '')
    item.style.paddingLeft = (10 + (f ? f.split('/').length * 16 : 0)) + 'px'
    item.title = f || $('title').textContent
    item.append(icon(f ? 'folder' : 'box'), node('span', last(item.title)))
    tree.append(item)
  }
  const crumbs = $('crumbs')
  crumbs.replaceChildren()
  for (let i = 0; i < nested.length; i++) {
    const outer = nested[i]
    crumbs.append(button(last(i ? nested[i-1].name : path), () => load({
      nested:nested.slice(0,i), encoding:outer.encoding, folder:parentOf(outer.name), offset:0
    }, true)), '›')
  }
  crumbs.append(button($('title').textContent, () => navigate('')))
  let dir = ''
  for (const part of folder.split('/').filter(Boolean)) {
    dir = dir ? dir + '/' + part : part
    const dest = dir
    crumbs.append('›', button(part, () => navigate(dest)))
  }
  crumbs.scrollLeft = crumbs.scrollWidth
  $('rows').replaceChildren()
  $('empty').hidden = page.count > 0
  for (const row of page.entries) {
    const tr = node('tr')
    const check = node('input')
    check.type = 'checkbox'
    check.setAttribute('aria-label', '选择 ' + row.name)
    check.checked = selected.has(row.name)
    check.disabled = row.kind === 'link'
    check.onchange = () => {
      if (check.checked) selected.set(row.name, row.encrypted)
      else selected.delete(row.name)
      selection()
    }
    const title = button('', () => enter(row), 'name')
    title.append(icon(typeIcon(row)), node('span', last(row.name)))
    title.title = row.name
    if (row.encrypted) title.append(icon('lock'))
    title.disabled = check.disabled
    tr.insertCell().append(check)
    tr.insertCell().append(title)
    tr.insertCell().textContent = row.kind === 'dir' ? '—' : size(row.size)
    const action = tr.insertCell()
    if (row.kind === 'file') action.append(button('下载', () => download(row.name), 'link'))
    if (row.kind === 'link') action.textContent = '已跳过'
    $('rows').append(tr)
  }
  document.querySelector('.scroll').scrollTop = 0
  $('previous').hidden = $('next').hidden = page.count <= 300
  $('previous').disabled = offset === 0
  $('next').disabled = offset + page.entries.length >= page.count
  $('stats').textContent = (page.count > 300 ? (offset+1) + '–' + (offset+page.entries.length) + ' / ' : '') +
    page.count + ' 项 · 压缩包 ' + size(page.compressed)
  selection()
}
function selection() {
  const boxes = $('rows').querySelectorAll('input:enabled')
  const count = [...boxes].filter(el => el.checked).length
  $('checkAll').disabled = !boxes.length
  $('checkAll').checked = count > 0 && count === boxes.length
  $('checkAll').indeterminate = count > 0 && count < boxes.length
  $('extractLabel').textContent = selected.size ? '解压所选' : '全部解压'
  $('clear').hidden = !selected.size
  $('clear').textContent = '清除选择 (' + selected.size + ')'
  $('download').disabled = selected.size !== 1 || folders.has(selected.keys().next().value)
}
$('checkAll').onchange = () => {
  for (const el of $('rows').querySelectorAll('input:enabled')) {
    el.checked = $('checkAll').checked
    const {name, encrypted} = page.entries[el.closest('tr').sectionRowIndex]
    if (el.checked) selected.set(name, encrypted)
    else selected.delete(name)
  }
  selection()
}
$('clear').onclick = () => { selected.clear(); draw() }
$('previous').onclick = () => load({offset:current.offset - 300})
$('next').onclick = () => load({offset:current.offset + 300})
$('refresh').onclick = () => load({refresh:true, folder:'', offset:0}, true)
$('encoding').onchange = e => load({encoding:e.target.value, folder:'', offset:0}, true)

function askPassword(request, reset, message = '', depth = null) {
  delete request.password
  depth ??= request.nested.length
  const name = archiveName(request, depth)
  $('passwordHint').textContent = message ? name + ' · ' + message : name
  $('unlock').showModal()
  $('passwordForm').onsubmit = event => {
    event.preventDefault()
    const password = $('secret').value
    $('unlock').close()
    openPage({...request, password, password_depth:depth}, reset)
  }
}
$('unlock').onclose = () => {
  if (!$('unlock').open) {
    $('secret').value = ''
    $('passwordForm').onsubmit = null
  }
}
$('password').onclick = () => askPassword(current, false)

async function download(name) {
  const request = current
  try {
    const {url} = await api('download', {...request, name})
    const link = node('a')
    link.href = url
    link.download = last(name)
    link.click()
  } catch (err) {
    if (request !== current) return
    if (err.message.includes('密码')) {
      $('preview').close()
      askPassword(request, false, err.message, err.passwordDepth)
    } else toast(err.message)
  }
}
$('download').onclick = () => download(selected.keys().next().value)
let previewURL, previewId = 0
$('preview').onclose = () => { previewId++; if (previewURL) URL.revokeObjectURL(previewURL) }
function textPreview(text) {
  const pre = node('pre')
  let cursor = 0
  // Highlight common config keys and log levels with text nodes only.
  for (const match of text.matchAll(/^[ \t]*(?:"[^"\r\n]{1,100}"|[\w.-]{1,100})(?=[ \t]*[:=])|\b(?:WARN|ERROR|INFO|DEBUG)\b/gm)) {
    pre.append(text.slice(cursor, match.index), node('b', match[0]))
    cursor = match.index + match[0].length
    if (pre.childElementCount >= 2000) break
  }
  pre.append(text.slice(cursor))
  return pre
}
async function preview(name) {
  const id = ++previewId
  $('previewName').textContent = last(name)
  $('viewer').replaceChildren(node('p','正在读取…'))
  $('preview').showModal()
  $('save').onclick = () => download(name)
  try {
    const blob = await api('preview', {...current, name})
    if (previewId !== id) return
    if (blob.type.startsWith('image/')) {
      const img = node('img')
      img.src = previewURL = URL.createObjectURL(blob)
      img.alt = name
      $('viewer').replaceChildren(img)
    } else {
      const bytes = await blob.arrayBuffer()
      let text
      try { text = new TextDecoder('utf-8', {fatal:true}).decode(bytes) }
      catch { text = new TextDecoder('gbk').decode(bytes) }
      if (text.includes('\0')) throw Error('暂不支持预览此文件，请下载后查看')
      if (id === previewId) $('viewer').replaceChildren(textPreview(text))
    }
  } catch (err) {
    if (previewId !== id) return
    $('viewer').replaceChildren(node('p', err.message))
    if (err.message.includes('密码')) {
      $('preview').close()
      askPassword(current, false, err.message, err.passwordDepth)
    }
  }
}

let choosingDest, locationPath, fileVersion = 0
async function browse(path = '') {
  const version = ++fileVersion
  $('locations').replaceChildren(node('p','正在读取…'))
  $('choose').disabled = $('up').disabled = true
  $('current').textContent = path || '已授权目录'
  try {
    const data = await api('fs/list', {path})
    if (version !== fileVersion) return
    locationPath = path
    $('up').disabled = !path
    $('up').onclick = () => browse(data.parent)
    $('choose').disabled = !path
    $('locations').replaceChildren()
    for (const item of data.entries) {
      if (choosingDest && !item.dir) continue
      const row = button('', () => {
        if (item.dir) return browse(item.path)
        $('files').close()
        load({path:item.path, nested:[], encoding:'', folder:'', offset:0}, true)
      })
      row.append(icon(item.dir ? 'folder' : 'box'), node('span', path ? last(item.path) : item.path))
      $('locations').append(row)
    }
    if (!$('locations').childElementCount) $('locations').append(node('p', !path ?
      '请点击「授权新目录」选择 NAS 上的文件夹' : choosingDest ? '没有子目录' : '没有子目录或支持的压缩包'))
  } catch (err) {
    if (version !== fileVersion) return
    $('locations').replaceChildren(node('p', err.message))
    $('up').disabled = !path
    $('up').onclick = () => browse()
  }
}
function choose(dest) {
  choosingDest = dest
  $('fileTitle').textContent = dest ? '选择解压目录' : '选择压缩包'
  $('choose').hidden = !dest
  $('files').showModal()
  browse(dest ? $('destination').textContent : '')
}
$('start').onclick = $('open').onclick = () => choose(false)
picker.then(() => $('authorize').disabled = false)
$('authorize').onclick = async () => {
  try {
    const path = await authorize()
    if (path) browse(path)
  } catch (err) { toast(err.message) }
}
$('choose').onclick = () => {
  $('destination').textContent = locationPath
  updateDestination()
  $('files').close()
}
function updateDestination() {
  const create = $('createFolder').checked
  $('folderPreview').hidden = !create
  $('targetPath').textContent = create ? $('destination').textContent + '/' + page.folder_name : ''
}
$('createFolder').onchange = updateDestination
const extractPassword = $('extractPassword')
let passwordDepth
function showExtractPassword(encrypted, depth = current.nested.length) {
  passwordDepth = depth
  const outer = depth < current.nested.length
  $('extractPasswordField').hidden = !encrypted
  extractPassword.value = ''
  extractPassword.required = encrypted && (outer || !page.password_set)
  extractPassword.placeholder = page.password_set ? '已使用会话密码，输入新密码可更换' : '所选内容已加密，请输入密码'
  if (outer) extractPassword.placeholder = '请输入外层压缩包密码 · ' + archiveName(current, depth)
  $('submit').disabled = extractPassword.required
}
extractPassword.oninput = () => { $('submit').disabled = !extractPassword.validity.valid }
$('options').onclose = () => { extractPassword.value = '' }
$('options').oncancel = event => {
  if ($('extractForm').inert) event.preventDefault()
}
$('extract').onclick = () => {
  $('scope').textContent = selected.size ? '解压所选 ' + selected.size + ' 项' : '全部解压'
  $('destination').textContent = parentOf(current.path)
  $('createFolder').checked = false
  $('createFolder').disabled = !page.folder_name
  updateDestination()
  $('policy').value = 'skip'
  showExtractPassword(selected.size ? [...selected.values()].some(Boolean) : page.has_encrypted)
  $('options').showModal()
  if (extractPassword.required) extractPassword.focus()
}
$('destination').onclick = () => choose(true)
$('extractForm').onsubmit = async event => {
  event.preventDefault()
  if ($('submit').disabled) return
  $('extractForm').inert = true
  $('submit').disabled = true
  $('submit').textContent = '检查中…'
  try {
    const request = {...current, names:[...selected.keys()], dest:$('destination').textContent,
      create_folder:$('createFolder').checked, policy:$('policy').value}
    if (!$('extractPasswordField').hidden && extractPassword.value) {
      request.password = extractPassword.value
      request.password_depth = passwordDepth
    }
    await api('extract', request)
    if (request.password && passwordDepth === current.nested.length) page.password_set = true
    $('options').close()
    $('tasks').click()
  } catch (err) {
    if (err.code === 'password_required') {
      const depth = err.passwordDepth ?? current.nested.length
      if (depth === passwordDepth && extractPassword.value) toast(err.message)
      if (depth === current.nested.length) page.password_set = false
      showExtractPassword(true, depth)
    } else toast(err.message)
  } finally {
    $('extractForm').inert = false
    $('submit').textContent = '开始解压'
    $('submit').disabled = !extractPassword.validity.valid
    if ($('options').open && extractPassword.required) extractPassword.focus()
  }
}

const states = {pending:'等待中',running:'解压中',done:'已完成',canceled:'已取消',failed:'失败',bomb_suspected:'疑似压缩炸弹'}
async function openDestination(dest) {
  try {
    const sdk = await picker
    if (!sdk?.openFileManager || sdk.isStandaloneWeb) {
      toast('请在飞牛桌面或客户端中打开目标目录')
      return
    }
    await sdk.openFileManager(dest)
  } catch {
    toast('无法打开目标目录，请检查目录是否存在及访问权限')
  }
}

function createJob(job) {
  const item = $('jobTemplate').content.firstElementChild.cloneNode(true)
  item.dataset.id = job.id
  const title = item.querySelector('strong')
  title.textContent = last(job.path)
  title.title = job.path
  item.querySelector('.job-dest').textContent = '解压到 ' + job.dest
  item.querySelector('.track').setAttribute('aria-label', title.textContent + ' 解压进度')
  return item
}

function updateJob(item, job) {
  const done = job.state === 'done'
  if (item.dataset.state !== job.state) {
    item.dataset.state = job.state
    item.querySelector('.job-state').textContent = states[job.state]
    const actions = item.querySelector('.job-actions')
    actions.replaceChildren()
    if (job.state === 'pending' || job.state === 'running') {
      const cancel = button('取消', async () => {
        cancel.disabled = true
        try {
          await api('cancel', {id:job.id})
          cancel.textContent = '取消中…'
          poll()
        } catch (err) {
          cancel.disabled = false
          toast(err.message)
        }
      })
      actions.append(cancel)
    } else {
      if (done) {
        const open = button('打开目标目录', () => openDestination(job.dest), 'open-dest')
        open.prepend(icon('folder'))
        actions.append(open)
      }
      const remove = button('删除记录', async () => {
        remove.disabled = true
        try {
          await api('tasks/delete', {id:job.id})
          poll()
        } catch (err) {
          remove.disabled = false
          toast(err.message)
        }
      }, 'delete-job')
      remove.title = '仅删除任务记录，保留压缩包和已解压文件'
      actions.append(remove)
    }
  }

  const track = item.querySelector('.track')
  const unknown = job.state === 'running' && !job.total
  const value = done ? 100 : job.total ? Math.min(100, job.processed * 100 / job.total) : 0
  const percent = Math.floor(value)
  if (unknown) track.removeAttribute('aria-valuenow')
  else track.setAttribute('aria-valuenow', percent)
  item.querySelector('.fill').style.width = unknown ? '' : value + '%'
  item.querySelector('.percent').textContent = unknown ? '' : percent + '%'
  const amount = unknown ? '正在读取压缩包' : size(job.processed) + ' / ' + size(job.total)
  item.querySelector('.job-meta').textContent = amount + ' · ' + new Date(job.created*1000).toLocaleString()
  const notes = item.querySelector('.job-notes')
  notes.replaceChildren()
  if (job.error) notes.append(node('p', job.error, 'error'))
  for (const warning of job.warnings) notes.append(node('p', warning))
}

function renderJobs(jobs) {
  const list = $('jobs')
  if (!jobs.length) {
    list.replaceChildren(node('p','暂无解压任务'))
    return
  }
  // Keep each progress animation and focused action alive between polls.
  const previous = new Map([...list.children].map(item => [item.dataset.id, item]))
  jobs.forEach((job, index) => {
    const item = previous.get(job.id) || createJob(job)
    previous.delete(job.id)
    updateJob(item, job)
    const current = list.children.item(index)
    if (current !== item) list.insertBefore(item, current)
  })
  for (const item of previous.values()) item.remove()
}

let timer, pollId = 0
async function poll() {
  clearTimeout(timer)
  const id = ++pollId
  try {
    const jobs = await api('tasks')
    if (pollId !== id) return
    const active = jobs.filter(job => ['pending','running'].includes(job.state)).length
    $('active').hidden = !active
    $('active').textContent = active
    if (active || $('history').open) timer = setTimeout(poll, active ? 1000 : 5000)
    if ($('history').open) renderJobs(jobs)
  } catch (err) {
    if (pollId === id && $('history').open) {
      toast(err.message)
      timer = setTimeout(poll, 5000)
    }
  }
}
$('tasks').onclick = () => { $('history').showModal(); poll() }
poll()
const path = new URLSearchParams(location.search).get('path')
if (path) load({path}, true)
