import {Idpass, ThemeCatalog, ThemeConfig} from './headless.mjs'

// Treat boot as a display preference, never as proof of identity.
export function fromFrappe(client, boot, {returnTo, errorLog, registration = true, resetPassword = true, navigate, logoutReceiver, tabs, fetch, storage, profile, loginHelp, organization, providers, organizations, organizationPolicies, verificationPolicy, riskPolicy, maxAge, now, clock}) {
  const locale = typeof boot?.lang === 'string' ? boot.lang.replace('_', '-') : undefined
  return new Idpass(client, {returnTo, errorLog, registration, resetPassword, locale, navigate, logoutReceiver, tabs, fetch, storage, profile, loginHelp, organization, providers, organizations, organizationPolicies, verificationPolicy, riskPolicy, maxAge, now, clock})
}

// Extracts Frappe's visual theme preference into a separate ThemeConfig without entering auth state.
export function themeFromFrappe(boot, themes = ThemeCatalog.DEFAULT) {
  const catalog = themes instanceof ThemeCatalog ? themes : new ThemeCatalog(themes)
  const raw = typeof boot?.desk_theme === 'string' ? boot.desk_theme.trim().toLowerCase() : ''
  const preferred = raw === 'dark' && catalog.has('dark')
    ? 'dark'
    : (catalog.has('light') ? 'light' : catalog.names()[0])
  return ThemeConfig.from(catalog.get(preferred))
}
