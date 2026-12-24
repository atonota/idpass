(() => {
  const root = document.querySelector('.idpass-usage')
  const form = root?.querySelector('form')
  if (!form) return
  const button = form.querySelector('button')
  const warning = form.querySelector('[role="alert"]')
  root.dataset.keyboard = 'off'
  document.addEventListener('keydown', event => {
    if (event.key === 'Tab') root.dataset.keyboard = 'on'
  })
  for (const event of ['pointerdown', 'touchstart']) {
    document.addEventListener(event, () => { root.dataset.keyboard = 'off' }, {passive: true})
  }
  form.addEventListener('submit', async event => {
    event.preventDefault()
    if (button.disabled) return
    button.disabled = true
    const data = new FormData(form)
    const token = data.get('csrf_token')
    data.delete('csrf_token')
    try {
      if (!token) throw new Error()
      const response = await fetch('/api/method/idpass_cloud.overage_consent.accept', {
        method: 'POST', credentials: 'same-origin', redirect: 'error', body: data,
        headers: {'Accept': 'application/json', 'X-Frappe-CSRF-Token': token},
      })
      if (!response.ok) throw new Error()
      const {message} = await response.json()
      if (!['recorded', 'already-recorded'].includes(message?.status) ||
          ['organization', 'quote_id', 'total'].some(key => message[key] !== data.get(key))) {
        throw new Error()
      }
      window.location.reload()
    } catch {
      // An interrupted response may already have been committed. Read back before retrying.
      warning.hidden = false
    }
  })
})()
