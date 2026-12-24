// Klavyeyle form gönderimi, boş alan denetimi ve hata sonrasında odak koruması (AJA-1125, ID-62).
// Keycloak boş formu "e-posta ya da parola yanlış" diye bildirir. Bu betik formu göndermeden önce
// boş alanı bulur ve hatayı o alanın altına yazar. Metinler formun data-at-empty-* özniteliklerinden gelir.
// Hata alanın erişilebilir açıklamasıdır (aria-describedby). İlk boş alan odak alır.
// Betik çalışmazsa sunucu yine boş e-posta alanını adıyla bildirir (login.ftl).
// Kod alanı (ID-65): data-at-code-length taşıyan alana yapıştırılan metin tek değer olur.
// Eksik kod gönderilmez. Hata metni formun data-at-short-* özniteliğinden gelir.
// Kod hiçbir yerde sayıya çevrilmez. Böylece baştaki sıfır korunur. Kod günlüğe yazılmaz.
// boş alanı bulur, hatayı o alanın altına yazar ve odağı ilk boş alana taşır.
// Parola doğrulaması sunucuya bırakılır. Gönderim sırasında düğme disabled yapılmaz (aria-disabled kullanılır),
// böylece odak belge başına (document.body) kaçmaz. Sunucu hatayla döndüğünde odak ilk hatalı alana yerleşir.
(function () {
  var ERROR_CLASS = 'at-m-error';
  var DISABLED_CLASS = 'at-m-aria-disabled';
  var registrationWarnings = new WeakMap();

  function isHiddenOrDisabled(el) {
    if (!el || el.disabled || el.type === 'hidden') return true;
    if (el.hidden) return true;
    if (typeof el.getAttribute === 'function' && el.getAttribute('tabindex') === '-1') return true;
    if (typeof el.closest === 'function' && el.closest('[hidden], [aria-hidden="true"]')) return true;
    if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
      var node = el;
      while (node && node.nodeType === 1) {
        var style = window.getComputedStyle(node);
        if (style && (style.display === 'none' || style.visibility === 'hidden')) return true;
        node = node.parentElement;
      }
    }
    return false;
  }

  function fieldParts(form, name) {
    var input = form.querySelector('[name="' + name + '"]');
    if (!input) return null;
    return {
      input: input,
      control: typeof input.closest === 'function' ? input.closest('.at-c-form-control') : null,
      container: document.getElementById('input-error-container-' + name),
    };
  }

  function describe(input, id, on) {
    var ids = (input.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean);
    ids = ids.filter(function (value) { return value !== id; });
    if (on) ids.push(id);
    if (ids.length) input.setAttribute('aria-describedby', ids.join(' '));
    else input.removeAttribute('aria-describedby');
  }

  function clearError(parts, name) {
    registrationWarnings.delete(parts.input);
    var id = 'input-error-' + name;
    if (parts.container) parts.container.textContent = '';
    parts.input.removeAttribute('aria-invalid');
    if (parts.control) parts.control.classList.remove(ERROR_CLASS);
    describe(parts.input, id, false);
  }

  // Aynı yapıyı Keycloak'ın field.ftl şablonu da sunucu hatası için kurar.
  function showError(parts, name, text) {
    var id = 'input-error-' + name;
    var helper = document.createElement('div');
    helper.className = 'at-c-form__helper-text';
    var list = document.createElement('div');
    list.className = 'at-c-helper-text';
    var item = document.createElement('div');
    item.className = 'at-c-helper-text__item ' + ERROR_CLASS;
    item.id = id;
    var span = document.createElement('span');
    span.className = 'at-c-helper-text__item-text at-m-error at-feedback-text';
    span.textContent = text;
    item.appendChild(span);
    list.appendChild(item);
    helper.appendChild(list);
    parts.container.textContent = '';
    parts.container.appendChild(helper);
    if (parts.input.form && parts.input.form.id === 'kc-register-form') {
      registrationWarnings.set(parts.input, { parts: parts, name: name, helper: helper });
    }
    parts.input.setAttribute('aria-invalid', 'true');
    if (parts.control) parts.control.classList.add(ERROR_CLASS);
    describe(parts.input, id, true);
  }

  document.addEventListener('input', function (event) {
    var warning = registrationWarnings.get(event.target);
    if (!warning || !event.target.value.trim()) return;
    // Sunucunun sonradan yazdığı hata ve diğer alanların uyarıları korunur.
    var container = warning.parts.container;
    if (container.firstChild === warning.helper && container.lastChild === warning.helper) {
      clearError(warning.parts, warning.name);
    }
  });

  function codeLength(input) {
    var length = parseInt(input.getAttribute('data-at-code-length') || '', 10);
    return length > 0 ? length : 0;
  }

  // Panodaki metinden kodu çıkarır. Örneğin "012 345", "012-345" ve "Kodunuz: 012345" metni "012345" olur.
  function pastedCode(text, length) {
    var joined = String(text).replace(/(\d)[\s-]+(?=\d)/g, '$1');
    var runs = joined.match(/\d+/g) || [];
    if (runs.length !== 1 || runs[0].length > length) return '';
    return runs[0];
  }

  function requiredNames(form) {
    return (form.getAttribute('data-at-required') || '').split(/\s+/).filter(Boolean);
  }

  function isAtDocumentRoot() {
    var active = document.activeElement;
    return !active || active === document.body || active === document.documentElement;
  }

  function findFirstVisible(list) {
    for (var i = 0; i < list.length; i += 1) {
      if (!isHiddenOrDisabled(list[i])) return list[i];
    }
    return null;
  }

  function submitButtons(form) {
    return form.querySelectorAll('button[type="submit"], input[type="submit"]');
  }

  function resetSubmittingForms() {
    var forms = document.querySelectorAll('form[data-at-submitting]');
    for (var i = 0; i < forms.length; i += 1) {
      forms[i].removeAttribute('data-at-submitting');
      var buttons = submitButtons(forms[i]);
      for (var j = 0; j < buttons.length; j += 1) {
        buttons[j].removeAttribute('aria-disabled');
        buttons[j].classList.remove(DISABLED_CLASS);
      }
    }
  }

  function submitForm(form) {
    var buttons = submitButtons(form);
    var submitter = findFirstVisible(buttons);
    if (typeof form.requestSubmit === 'function') {
      if (submitter) form.requestSubmit(submitter);
      else form.requestSubmit();
      return;
    }
    var submitEvent = new Event('submit', { bubbles: true, cancelable: true });
    if (form.dispatchEvent(submitEvent) && typeof form.submit === 'function') {
      form.submit();
    }
  }

  function prepare() {
    var forms = document.querySelectorAll('form[data-at-required]');
    for (var i = 0; i < forms.length; i += 1) {
      var names = requiredNames(forms[i]);
      for (var j = 0; j < names.length; j += 1) {
        var parts = fieldParts(forms[i], names[j]);
        if (!parts || !parts.container) continue;
        // Bölge baştan durur. Sonradan yazılan hata ekran okuyucuda okunur.
        parts.container.setAttribute('aria-live', 'polite');
      }
    }

    // Sunucunun yazdığı alan hataları tüm formlarda ilgili alanla ilişkilendirilir.
    var controls = document.querySelectorAll('input, select, textarea');
    for (var k = 0; k < controls.length; k += 1) {
      var control = controls[k];
      var key = control.getAttribute('name') || control.getAttribute('id');
      if (!key) continue;
      var errEl = document.getElementById('input-error-' + key);
      if (errEl && (errEl.textContent || '').trim() !== '') {
        control.setAttribute('aria-invalid', 'true');
        describe(control, 'input-error-' + key, true);
      }
    }

    var alerts = document.querySelectorAll('.at-c-alert.at-m-danger');
    for (var a = 0; a < alerts.length; a += 1) {
      if (!alerts[a].hasAttribute('role')) alerts[a].setAttribute('role', 'alert');
    }

    var scope = document.querySelector('main') || document;

    // Sunucu alan hatasıyla döndüyse odak doğrudan ilk hatalı alana gider; belge başına kaçmaz.
    var invalidControls = scope.querySelectorAll(
      'input[aria-invalid="true"], select[aria-invalid="true"], textarea[aria-invalid="true"]'
    );
    var firstInvalid = findFirstVisible(invalidControls);
    if (firstInvalid) {
      firstInvalid.focus();
      return;
    }

    // Alan hatası yoksa ama genel hata uyarısı varsa odak yine main içinde kalır.
    var dangerAlert = scope.querySelector('.at-c-alert.at-m-danger');
    if (dangerAlert && isAtDocumentRoot()) {
      var retryTarget =
        findFirstVisible(scope.querySelectorAll('[autofocus]')) ||
        findFirstVisible(scope.querySelectorAll('input, select, textarea, button, a[href]'));
      if (retryTarget) {
        retryTarget.focus();
      } else {
        dangerAlert.setAttribute('tabindex', '-1');
        dangerAlert.focus();
      }
      return;
    }

    if (isAtDocumentRoot()) {
      var autoTarget = findFirstVisible(scope.querySelectorAll('[autofocus]'));
      if (autoTarget) autoTarget.focus();
    }
  }

  document.addEventListener('keydown', function (event) {
    if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey || event.metaKey) return;
    var target = event.target;
    if (!target || target.nodeType !== 1) return;

    if (event.key === 'Enter' && !event.shiftKey && target.tagName === 'INPUT') {
      var type = (target.getAttribute('type') || 'text').toLowerCase();
      if (type === 'button' || type === 'submit' || type === 'reset' || type === 'hidden' || type === 'file') return;
      if (isHiddenOrDisabled(target)) return;
      var form = target.form || (typeof target.closest === 'function' ? target.closest('form') : null);
      if (!form) return;
      event.preventDefault();
      submitForm(form);
      return;
    }

    if ((event.key === ' ' || event.key === 'Spacebar') && !event.shiftKey && typeof target.closest === 'function') {
      var buttonLink = target.closest('a[class*="c-button"][href], a[role="button"][href]');
      if (buttonLink) {
        event.preventDefault();
        buttonLink.click();
      }
    }
  });

  document.addEventListener(
    'submit',
    function (event) {
      var form = event.target;
      if (!form || form.tagName !== 'FORM' || !form.hasAttribute('data-at-required')) return;

      if (form.getAttribute('data-at-submitting') === 'true') {
        event.preventDefault();
        event.stopImmediatePropagation();
        return;
      }

      if (form.hasAttribute('data-at-required')) {
        var names = requiredNames(form);
        var firstEmpty = null;
        var checked = [];
        for (var i = 0; i < names.length; i += 1) {
          var parts = fieldParts(form, names[i]);
          // Gizli ya da görünmeyen alan denetlenmez. Örneğin yeniden girişte e-posta yalnız yazıdır.
          if (!parts || !parts.container || isHiddenOrDisabled(parts.input)) continue;
          var value = parts.input.type === 'password' ? parts.input.value : parts.input.value.trim();
          var length = codeLength(parts.input);
          var short = value !== '' && length > 0 && !new RegExp('^\\d{' + length + '}$').test(value);
          checked.push({ parts: parts, name: names[i], empty: value === '', short: short });
        }
        var anyInvalid = checked.some(function (field) { return field.empty || field.short; });
        if (anyInvalid) {
          // Form gönderilmez ve düğme kilitlenmez; odak ilk boş alana taşınır.
          event.preventDefault();
          event.stopImmediatePropagation();
          for (var j = 0; j < checked.length; j += 1) {
            var field = checked[j];
            clearError(field.parts, field.name);
            if (field.empty || field.short) {
              showError(field.parts, field.name, form.getAttribute((field.empty ? 'data-at-empty-' : 'data-at-short-') + field.name) || '');
              if (!firstEmpty) firstEmpty = field.parts.input;
            }
          }
          if (firstEmpty) firstEmpty.focus();
          return;
        }
        for (var c = 0; c < checked.length; c += 1) {
          clearError(checked[c].parts, checked[c].name);
        }
      }

      if (event.defaultPrevented) return;
      form.setAttribute('data-at-submitting', 'true');
      // The application may cancel submission after capture. Keep a retry possible.
      setTimeout(function () {
        if (!event.defaultPrevented) return;
        form.removeAttribute('data-at-submitting');
        for (var j = 0; j < buttons.length; j += 1) {
          buttons[j].removeAttribute('aria-disabled');
          buttons[j].classList.remove(DISABLED_CLASS);
        }
      });
      var buttons = submitButtons(form);
      for (var b = 0; b < buttons.length; b += 1) {
        buttons[b].setAttribute('aria-disabled', 'true');
        buttons[b].classList.add(DISABLED_CLASS);
      }
    },
    true
  );

  // Yapıştırılan kod alandaki eski değerin yerine geçer. Tarayıcı metni ayrıca eklemez.
  document.addEventListener(
    'paste',
    function (event) {
      var input = event.target;
      if (!(input instanceof HTMLInputElement) || !input.hasAttribute('data-at-code-length')) return;
      var data = event.clipboardData;
      var text = data ? data.getData('text') || data.getData('text/plain') : '';
      if (!text) return;
      event.preventDefault();
      input.value = pastedCode(text, codeLength(input));
      input.dispatchEvent(new Event('input', { bubbles: true }));
    },
    true
  );
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('pageshow', resetSubmittingForms);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', prepare);
  else prepare();
})();
