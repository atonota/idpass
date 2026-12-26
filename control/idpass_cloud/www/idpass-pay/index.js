(() => {
  const root = document.querySelector('.idpass-pay')
  if (!root) return
  const warning = root.querySelector('.ip-alert')
  const {environment, token, transaction, success, cancel} = root.dataset
  // Paddle.js loads from Paddle's address. Without it the page only shows the warning.
  if (typeof window.Paddle?.Initialize !== 'function' || !/^txn_[a-z0-9]{26}$/.test(transaction ?? '')) {
    warning.hidden = false
    return
  }
  let paid = false
  try {
    if (environment === 'sandbox') window.Paddle.Environment.set('sandbox')
    window.Paddle.Initialize({
      token,
      checkout: {settings: {successUrl: success}},
      // Closing the form before payment takes no money. The quote page says so.
      // After a payment the quote page waits for Paddle's notification instead.
      eventCallback: event => {
        if (event?.name === 'checkout.completed') paid = true
        if (event?.name === 'checkout.closed') window.location.assign(paid ? success : cancel)
      },
    })
    window.Paddle.Checkout.open({transactionId: transaction})
  } catch {
    warning.hidden = false
  }
})()
