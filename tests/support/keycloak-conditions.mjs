// Stands in for Keycloak 26 "conditional-user-attribute" as imported from keycloak.json.
// Keycloak replaces ${NAME:default} placeholders at realm import from the server environment.
export function resolvePlaceholder(value, env = process.env) {
  return String(value).replace(/\$\{([A-Z0-9_]+)(?::([^}]*))?\}/g, (_, name, fallback) => env[name] ?? fallback ?? '')
}

// Java Matcher.matches(): the whole value must match. A missing attribute never matches.
export function userAttributeCondition(config, user, env = process.env) {
  const expected = resolvePlaceholder(config.attribute_expected_value, env)
  const values = [user.attributes?.[config.attribute_name] ?? []].flat()
  const matched = values.some(value => config.regex === 'true'
    ? new RegExp('^(?:' + expected + ')$').test(value)
    : value === expected)
  return matched !== (config.not === 'true')
}
