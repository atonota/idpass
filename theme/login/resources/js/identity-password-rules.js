// Parola kuralları (ID-76).
// Kurallar Keycloak'ın etkin parola politikasından gelir. password-validation.ftl bu politikayı
// sayfaya veri olarak yazar. Bu betik kuralları parola alanının altında liste olarak gösterir.
// Kullanıcı yazdıkça her kuralın yanında "Sağlandı" ya da "Eksik" yazar.
// Sunucu parolayı reddederse alan hatası ilgili kurala eşlenir. O kural "Eksik" olur.
// Parolayı yalnız Keycloak doğrular. Betik parolayı saklamaz, göndermez ve günlüğe yazmaz.

// Keycloak 26 politika adları. Sayımlar Java'nın Character sınıfıyla aynı kuralı izler.
const count = (password, pattern) => (password.match(pattern) || []).length
const sameAs = (password, value) => typeof value === 'string' && value !== '' &&
  password.toLowerCase() === value.trim().toLowerCase()

export const RULES = Object.freeze([
  {name: 'length', policies: ['length'], text: 'length', errors: ['length'],
    check: (password, value) => password.length >= value},
  {name: 'maxLength', policies: ['maxLength'], text: 'maxLength', errors: ['maxLength'],
    check: (password, value) => password.length <= value},
  {name: 'lowerCase', policies: ['lowerCase'], text: 'lowerCase', errors: ['lowerCase'],
    check: (password, value) => count(password, /\p{Ll}/gu) >= value},
  {name: 'upperCase', policies: ['upperCase'], text: 'upperCase', errors: ['upperCase'],
    check: (password, value) => count(password, /\p{Lu}/gu) >= value},
  {name: 'digits', policies: ['digits'], text: 'digits', errors: ['digits'],
    check: (password, value) => count(password, /\p{Nd}/gu) >= value},
  {name: 'specialChars', policies: ['specialChars'], text: 'specialChars', errors: ['specialChars'],
    check: (password, value) => count(password, /[^\p{L}\p{Nd}]/gu) >= value},
  // E-posta adresi kullanıcı adıdır. İki politika tek kural olarak görünür.
  {name: 'notEmail', policies: ['notUsername', 'notEmail'], text: 'notEmail', errors: ['notUsername', 'notEmail'],
    check: (password, value, context) => !sameAs(password, context.username) && !sameAs(password, context.email)},
].map(Object.freeze))

const NUMERIC = new Set(['length', 'maxLength', 'lowerCase', 'upperCase', 'digits', 'specialChars'])

// "length=12 maxLength=64 notUsername" biçimindeki politika listesini okur.
export function parsePolicies(text) {
  const policies = new Map()
  for (const part of String(text || '').split(/\s+/).filter(Boolean)) {
    const at = part.indexOf('=')
    const name = at === -1 ? part : part.slice(0, at)
    const raw = at === -1 ? '' : part.slice(at + 1)
    if (NUMERIC.has(name)) {
      if (!/^\d+$/.test(raw)) continue
      policies.set(name, Number(raw))
    } else {
      policies.set(name, true)
    }
  }
  return policies
}

const format = (template, value) => String(template || '').replace(/\{0\}/g, String(value))

// Sağlayıcının etkin politikasından görünen kural listesini kurar.
// texts ve errors, Keycloak mesaj şablonlarıdır. {0} yerine politika değeri yazılır.
export function activeRules(policies, {texts = {}, errors = {}} = {}) {
  const rules = []
  for (const rule of RULES) {
    const policy = rule.policies.find(name => policies.has(name))
    if (!policy) continue
    const value = policies.get(policy)
    if (NUMERIC.has(rule.name) && !(Number.isInteger(value) && value > 0)) continue
    const text = format(texts[rule.text], value)
    if (!text) continue
    rules.push(Object.freeze({
      name: rule.name,
      value,
      text,
      errors: Object.freeze(rule.errors.filter(name => policies.has(name)).map(name => format(errors[name], value)).filter(Boolean)),
    }))
  }
  return Object.freeze(rules)
}

// Her kural için sonucu verir: true sağlandı, false eksik.
export function evaluate(password, rules, context = {}) {
  const value = String(password ?? '')
  return Object.freeze(rules.map(rule => {
    const definition = RULES.find(item => item.name === rule.name)
    return Object.freeze({name: rule.name, met: definition.check(value, rule.value, context)})
  }))
}

// Sunucunun alan hatasını kurallara eşler. Keycloak birden çok hatayı aynı metinde birleştirebilir.
export function rulesForError(errorText, rules) {
  const text = String(errorText || '').replace(/\s+/g, ' ').trim()
  if (!text) return Object.freeze([])
  return Object.freeze(rules
    .filter(rule => rule.errors.some(error => text.includes(error.replace(/\s+/g, ' ').trim())))
    .map(rule => rule.name))
}

// Sayfadaki veri öğesinden ayarları okur. Öğeyi password-validation.ftl yazar.
export function readConfig(element) {
  const attr = name => element.getAttribute('data-at-' + name) || ''
  const texts = {}
  const errors = {}
  for (const rule of RULES) texts[rule.text] = attr('text-' + rule.text.toLowerCase())
  for (const rule of RULES) for (const name of rule.errors) errors[name] = attr('error-' + name.toLowerCase())
  return {
    field: attr('field'),
    title: attr('title'),
    met: attr('met'),
    missing: attr('missing'),
    policies: parsePolicies(attr('policies')),
    texts,
    errors,
  }
}

function describe(input, id) {
  const ids = (input.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean)
  if (!ids.includes(id)) ids.push(id)
  input.setAttribute('aria-describedby', ids.join(' '))
}

function setState(item, met, labels) {
  item.setAttribute('data-at-state', met ? 'met' : 'missing')
  item.state.textContent = met ? labels.met : labels.missing
}

// Listeyi parola alanının altına kurar ve alana bağlar. Döndürdüğü nesne testte ve hata ayıklamada kullanılır.
export function mount(doc, field) {
  const source = doc.getElementById('at-password-rules-' + field)
  const input = doc.getElementById(field)
  if (!source || !input) return null
  const config = readConfig(source)
  const rules = activeRules(config.policies, config)
  if (!rules.length) return null

  const id = 'at-password-rules-list-' + field
  const box = doc.createElement('div')
  box.className = 'at-c-password-rules'
  const title = doc.createElement('p')
  title.className = 'at-c-password-rules__title'
  title.id = id + '-title'
  title.textContent = config.title
  const list = doc.createElement('ul')
  list.className = 'at-c-password-rules__list'
  list.id = id
  list.setAttribute('aria-labelledby', title.id)
  const items = new Map()
  for (const rule of rules) {
    const item = doc.createElement('li')
    item.className = 'at-c-password-rules__item'
    item.setAttribute('data-at-rule', rule.name)
    const text = doc.createElement('span')
    text.className = 'at-c-password-rules__text'
    text.textContent = rule.text
    const state = doc.createElement('span')
    state.className = 'at-c-password-rules__state'
    item.appendChild(text)
    item.appendChild(state)
    item.state = state
    list.appendChild(item)
    items.set(rule.name, item)
  }
  box.appendChild(title)
  box.appendChild(list)

  // Liste alanın kendi grubunun sonuna girer. Grup bulunamazsa veri öğesinin yerinde kalır.
  const group = typeof input.closest === 'function' ? input.closest('.at-c-form__group') : null
  if (group) group.appendChild(box)
  else source.parentNode.insertBefore(box, source)
  describe(input, title.id)
  describe(input, id)

  const value = elementId => {
    const element = doc.getElementById(elementId)
    return element && typeof element.value === 'string' ? element.value : ''
  }
  const context = () => ({
    username: value('at-account-username') || value('username') || value('email'),
    email: value('email') || value('at-account-username'),
  })

  const labels = {met: config.met, missing: config.missing}
  const update = () => {
    if (input.value === '') {
      for (const item of items.values()) {
        item.removeAttribute('data-at-state')
        item.state.textContent = ''
      }
      return
    }
    for (const result of evaluate(input.value, rules, context())) setState(items.get(result.name), result.met, labels)
  }

  // Sunucu parolayı reddettiyse hata kurala eşlenir. Alan boş geldiği için öteki kurallar durumsuz kalır.
  const error = doc.getElementById('input-error-' + field) || doc.getElementById('input-error-password')
  const failed = rulesForError(error ? error.textContent : '', rules)
  for (const name of failed) setState(items.get(name), false, labels)

  input.addEventListener('input', update)
  return Object.freeze({rules, failed, list, update})
}
