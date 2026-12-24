// The account entry page of the customer area. It shows the provider name, the account center link
// and the sign-in help links together. It uses customerSignInLink, so local and example addresses are refused.
import {customerSignInLink} from '@atonota/idpass/login-help'

const UNAVAILABLE = 'Hesap bağlantısı şu an kullanılamıyor. Lütfen daha sonra yeniden deneyin.'

const ENTITIES = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}

function text(value) {
  return String(value).replace(/[&<>"']/g, char => ENTITIES[char])
}

function layout(title, body) {
  return `<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${text(title)}</title>
<style>
  :root {
    --font-body: Outfit, system-ui, sans-serif;
    --text-body: 1rem;
    --text-title: 1.5rem;
    --color-text: #1d2430;
    --color-muted: #4a5568;
    --color-link: #0b5c8c;
    --color-surface: #f6f7f9;
    --space-page: 1.25rem;
    --space-gap: 1rem;
    --target-min: 2.75rem;
  }
  body { margin: 0; font-family: var(--font-body); font-size: max(16px, var(--text-body)); color: var(--color-text); background: var(--color-surface); }
  main { max-width: 32rem; margin: 0 auto; padding: var(--space-page); display: grid; gap: var(--space-gap); }
  h1, h2 { font-size: var(--text-title); line-height: 1.3; margin: 0; overflow-wrap: break-word; }
  h2 { font-size: 1.125rem; }
  p, ul { margin: 0; }
  ul { padding: 0; list-style: none; display: grid; gap: 0.5rem; }
  .muted { color: var(--color-muted); overflow-wrap: break-word; }
  a { color: var(--color-link); display: inline-flex; align-items: center; min-height: var(--target-min); text-underline-offset: 0.2em; }
  a:focus { outline: none; }
  a:focus-visible { text-decoration-thickness: 0.2em; }
  @media (forced-colors: active) { a:focus-visible { outline: 2px solid CanvasText; } }
</style>
</head>
<body>
<main>
${body}
</main>
</body>
</html>
`
}

// settings: {provider, issuer, accountCenter, help, locale}. help is a LoginHelp record.
// The answer is {status, html}. A refused or unverified setting gives status 503 and no link.
export async function accountEntryPage(settings, {fetch = globalThis.fetch} = {}) {
  let link
  try {
    link = await customerSignInLink(settings, {fetch})
  } catch {
    // The refused address is not shown to the customer. The operator sees the reason in the server log.
    return {status: 503, html: layout('Hesap girişi', `<h1>Hesap girişi</h1>\n<p>${text(UNAVAILABLE)}</p>`)}
  }
  const host = new URL(link.issuer).host
  const help = link.help.map(item => `  <li><a href="${text(item.url)}" rel="noopener noreferrer">${text(item.label)}</a></li>`).join('\n')
  const body = `<h1>${text(link.provider)} ile hesabınıza girin</h1>
<p class="muted">Giriş sağlayıcısı: ${text(host)}</p>
<p><a href="${text(link.href)}" rel="noopener noreferrer">Hesap merkezine git</a></p>
<section aria-labelledby="help-title">
<h2 id="help-title">Giriş yardımı</h2>
<ul>
${help}
</ul>
</section>`
  return {status: 200, html: layout(link.provider + ' hesap girişi', body)}
}
