import {Idpass} from './headless.mjs'

// Treat boot as a display preference, never as proof of identity.
export function fromFrappe(client, boot, {returnTo, registration = true, resetPassword = true, navigate, fetch, storage}) {
  const locale = typeof boot?.lang === 'string' ? boot.lang.replace('_', '-') : undefined
  return new Idpass(client, {returnTo, registration, resetPassword, locale, navigate, fetch, storage})
}
