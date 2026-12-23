// Sunucu hatasının tek seferlik duyurusu (ID-66).
// Keycloak yanlış parolada sayfayı hata ile yeniden çizer. Sayfa açılırken var olan yazı ekran okuyucuda kendiliğinden okunmaz.
// Bu betik hatayı alanın açıklaması yapar (aria-describedby, aria-invalid).
// Sonra hatayı template.ftl içindeki #at-announce bölgesine bir kez yazar.
// Aynı ekran yeniden çizilirse duyuru yinelenmez. İşaret bu geçmiş kaydının durumunda (history.state) durur.
// Yeni bir gönderim yeni geçmiş kaydı açar. Bu yüzden yeni hata yine bir kez okunur.
// Betik parola, kullanıcı adı veya oturum verisi okumaz ve saklamaz.
(function () {
  var MARK = 'atAnnounced';
  var DELAY = 150;

  function text(node) {
    return (node && node.textContent ? node.textContent : '').replace(/\s+/g, ' ').trim();
  }

  function describe(input, id) {
    var ids = (input.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
    if (ids.indexOf(id) === -1) ids.push(id);
    input.setAttribute('aria-describedby', ids.join(' '));
    input.setAttribute('aria-invalid', 'true');
  }

  // Sunucunun yazdığı alan hatalarını alanlara bağlar ve hata metinlerini döndürür.
  function fieldErrors() {
    var found = [];
    var nodes = document.querySelectorAll('[id^="input-error-"]');
    for (var i = 0; i < nodes.length; i += 1) {
      var node = nodes[i];
      if (node.id.indexOf('input-error-container-') === 0) continue;
      var name = node.id.slice('input-error-'.length);
      var input = document.getElementById(name);
      if (input) describe(input, node.id);
      found.push(text(node));
    }
    return found;
  }

  function generalErrors() {
    var found = [];
    var nodes = document.querySelectorAll('.at-m-danger .at-feedback-text');
    for (var i = 0; i < nodes.length; i += 1) found.push(text(nodes[i]));
    return found;
  }

  function unique(list) {
    var out = [];
    for (var i = 0; i < list.length; i += 1) {
      if (list[i] && out.indexOf(list[i]) === -1) out.push(list[i]);
    }
    return out;
  }

  function announced(message) {
    var state = window.history && window.history.state;
    return !!(state && state[MARK] === message);
  }

  function remember(message) {
    if (!window.history || !window.history.replaceState) return;
    var state = window.history.state;
    var next = {};
    if (state && typeof state === 'object') {
      for (var key in state) if (Object.prototype.hasOwnProperty.call(state, key)) next[key] = state[key];
    }
    next[MARK] = message;
    window.history.replaceState(next, '');
  }

  function region() {
    var node = document.getElementById('at-announce');
    if (node) return node;
    node = document.createElement('div');
    node.id = 'at-announce';
    node.className = 'at-announce';
    node.setAttribute('role', 'alert');
    node.setAttribute('aria-atomic', 'true');
    document.body.appendChild(node);
    return node;
  }

  function run() {
    var message = unique(fieldErrors().concat(generalErrors())).join(' ');
    if (!message || announced(message)) return;
    remember(message);
    var live = region();
    // Bölge önce boş durur. Ekran okuyucu bölgeyi tanır, sonra gelen yazıyı okur.
    live.textContent = '';
    setTimeout(function () {
      live.textContent = message;
    }, DELAY);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', run, { once: true });
  else run();
})();
