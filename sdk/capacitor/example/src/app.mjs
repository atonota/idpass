// Screen logic of the idpass Capacitor sample. It has no DOM, so tests drive it with stand-in plugins.
// show({status, account, message}) draws the screen. The access token never reaches the screen.
//   status   'signed-out', 'waiting' or 'signed-in'
//   message  null, 'cancelled', 'failed', 'expired' or 'interrupted'

const withoutQuery = value => value.split(/[?#]/)[0]

export async function startApp({login, App, redirectUri, show}) {
  let busy = false
  let signedIn = false
  const draw = (message = null) => {
    const account = login.account
    if (account) {
      signedIn = true
      show({status: 'signed-in', account, message: null})
      return
    }
    // The session ended while the app was away. Say so once.
    const text = signedIn && message === null ? 'expired' : message
    signedIn = false
    show({status: 'signed-out', account: null, message: text})
  }

  // The phone may end the app while the browser is open. The app then starts again from its app link.
  // The started sign-in ended with the app, so the link is not used. Other links are ignored.
  const launch = await App.getLaunchUrl?.()
  const interrupted = typeof launch?.url === 'string' && withoutQuery(launch.url) === redirectUri
  draw(interrupted ? 'interrupted' : null)

  // The app comes back from the background. The session may have ended meanwhile.
  await App.addListener('resume', () => { if (!busy) draw() })

  return {
    async signIn() {
      if (busy) return
      busy = true
      show({status: 'waiting', account: null, message: null})
      try {
        const account = await login.signIn()
        busy = false
        draw(account ? null : 'cancelled')
      } catch {
        busy = false
        signedIn = false
        draw('failed')
      }
    },
  }
}
