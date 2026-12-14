const sdkReady = (async () => {
  const {TrimApp} = await import('./vendor/trim-web-app.js')
  const sdk = new TrimApp({appName:'Unbox'})
  await sdk.ready()
  return sdk
})()
const sidebarGroup = ['myFiles','otherShare','external','remote','favorites','team']
function standalonePicker(sdk) {
  const state = Array.from(crypto.getRandomValues(new Uint8Array(16)),
    byte => byte.toString(16).padStart(2,'0')).join('')
  const target = 'unbox-' + state
  const features = 'popup=yes,width=760,height=680,resizable=yes,scrollbars=yes'
  const popup = window.open('about:blank',target,features)
  if (!popup) throw Error('请允许浏览器弹出授权窗口')
  return new Promise((resolve,reject) => {
    function finish(paths, error) {
      clearInterval(check)
      clearTimeout(timeout)
      window.removeEventListener('message',receive)
      if (error) {
        popup.close()
        reject(error)
      } else resolve(paths)
    }
    function receive(event) {
      if (event.origin !== location.origin || event.source !== popup ||
          event.data?.type !== 'Unbox:auth') return
      const result = event.data.result
      if (result?.state !== state || result.appName !== 'Unbox' ||
          result.method !== 'pickUserFile') return
      finish(result.status === 'success' && !result.error ? result.path : null)
    }
    window.addEventListener('message',receive)
    const check = setInterval(() => { if (popup.closed) finish() },500)
    const timeout = setTimeout(() => finish(null,Error('授权超时')),300000)
    sdk.openAppAuth('pickUserFile',{
      appName:'Unbox', directory:true, sidebarGroup, state,
      redirectUri:new URL('auth-callback.html',document.baseURI).pathname
    },{target,features}).catch(error => finish(null,error))
  })
}

export const picker = Promise.race([
  sdkReady, new Promise(resolve => setTimeout(() => resolve(null), 10000))
]).catch(() => null)

export async function authorize() {
  const sdk = await picker
  if (!sdk) throw Error('飞牛授权窗口不可用，请在飞牛桌面中打开应用')
  let paths
  if (sdk.isStandaloneWeb) paths = await standalonePicker(sdk)
  else {
    const result = await sdk.pickUserFile({
      directory:true, multiple:false, title:'选择目录', okText:'确认授权', sidebarGroup
    })
    if (result?.code) return
    paths = result?.data
  }
  if (Array.isArray(paths) && paths.length === 1 && paths[0].startsWith('/'))
    return paths[0].replace(/\/+$/, '')
}
