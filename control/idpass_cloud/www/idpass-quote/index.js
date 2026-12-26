(() => {
  const root = document.querySelector('.idpass-quote')
  const forms = root ? [...root.querySelectorAll('form[data-step]')] : []
  if (!forms.length) return
  const warning = root.querySelector('.iq-alert')
  root.dataset.keyboard = 'off'
  document.addEventListener('keydown', event => {
    if (event.key === 'Tab') root.dataset.keyboard = 'on'
  })
  for (const event of ['pointerdown', 'touchstart']) {
    document.addEventListener(event, () => { root.dataset.keyboard = 'off' }, {passive: true})
  }
  // The server answers each step. Only a Stripe test page, the panel's Paddle page or a reload follows it.
  const paddlePage = url => {
    try {
      const target = new URL(url)
      return target.origin === window.location.origin && target.pathname === '/idpass-pay' &&
        /^_ptxn=txn_[a-z0-9]{26}$/.test(target.search.slice(1))
    } catch {
      return false
    }
  }
  const next = {
    approve: (message, data) => ['recorded', 'already-recorded'].includes(message?.status) &&
      ['organization', 'quote_id', 'total'].every(key => message[key] === data.get(key)) && (() => window.location.reload()),
    pay: (message, data) => message?.quote_id === data.get('quote_id') && (
      message.status === 'paid' ? () => window.location.reload()
        : ['created', 'existing'].includes(message.status) && typeof message.url === 'string' &&
          (message.url.startsWith('https://checkout.stripe.com/') || paddlePage(message.url)) &&
          (() => window.location.assign(message.url))),
  }
  for (const form of forms) {
    const button = form.querySelector('button')
    form.addEventListener('submit', async event => {
      event.preventDefault()
      if (button.disabled) return
      button.disabled = true
      warning.hidden = true
      const data = new FormData(form)
      const token = data.get('csrf_token')
      data.delete('csrf_token')
      try {
        if (!token) throw new Error()
        const response = await fetch(form.action, {
          method: 'POST', credentials: 'same-origin', redirect: 'error', body: data,
          headers: {'Accept': 'application/json', 'X-Frappe-CSRF-Token': token},
        })
        if (!response.ok) throw new Error()
        const {message} = await response.json()
        const go = next[form.dataset.step](message, data)
        if (!go) throw new Error()
        go()
      } catch {
        // A lost answer may already be saved on the server. Reading the page again shows it.
        warning.hidden = false
        button.disabled = false
      }
    })
  }
})()
