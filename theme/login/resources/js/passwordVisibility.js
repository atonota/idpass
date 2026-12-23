// Geçici parola görünürlüğü (ID-67).
// Görünürlük düğmesi bağlı olduğu parola alanını geçici olarak açık metne çevirir ve metin değerini korur.
// Düğmenin erişilebilir adı (aria-label) ve simgesi her durumda güncel tutulur.
// Sayfa değiştiğinde, form gönderildiğinde veya ekrandan ayrılındığında görünürlük sıfırlanır.
// Parola hiçbir yerde kopyalanmaz, doğrulanmaz ve günlüğe yazılmaz.
(function () {
  if (typeof document === 'undefined' || !document) return;

  var GUARD_ATTR = 'data-at-password-visibility';
  var root = document.documentElement;

  class PasswordVisibilityController {
    constructor(doc, win) {
      this.doc = doc;
      this.win = win;
      this.observing = false;
    }

    defaultLabels() {
      var lang = (this.doc.documentElement && this.doc.documentElement.getAttribute && this.doc.documentElement.getAttribute('lang')) || 'tr';
      if (/^en\b/i.test(lang)) {
        return { show: 'Show password', hide: 'Hide password' };
      }
      return { show: 'Parolayı gösterin', hide: 'Parolayı gizleyin' };
    }

    labelFor(button, visible) {
      var defaults = this.defaultLabels();
      var attr = visible ? 'data-label-hide' : 'data-label-show';
      var prop = visible ? 'labelHide' : 'labelShow';
      var fromAttr = button.getAttribute && button.getAttribute(attr);
      if (fromAttr) return fromAttr;
      if (button.dataset && button.dataset[prop]) return button.dataset[prop];
      return visible ? defaults.hide : defaults.show;
    }

    iconFor(button, visible) {
      var attr = visible ? 'data-icon-hide' : 'data-icon-show';
      var prop = visible ? 'iconHide' : 'iconShow';
      var fromAttr = button.getAttribute && button.getAttribute(attr);
      if (fromAttr) return fromAttr;
      if (button.dataset && button.dataset[prop]) return button.dataset[prop];
      return '';
    }

    iconNode(button) {
      if (button.querySelector) {
        var found = button.querySelector('i, [data-password-toggle-icon]');
        if (found) return found;
      }
      if (button.children) {
        if (typeof button.children.item === 'function') return button.children.item(0);
        if (button.children.length > 0) return button.children[0];
      }
      return null;
    }

    targetInput(button) {
      var id = button.getAttribute && button.getAttribute('aria-controls');
      if (!id || typeof this.doc.getElementById !== 'function') return null;
      return this.doc.getElementById(id);
    }

    applyState(button, visible) {
      if (!button) return;
      if (button.getAttribute && !button.getAttribute('type') && button.setAttribute) {
        button.setAttribute('type', 'button');
      }
      // Temel temanın doğrudan onclick ataması varsa çift tetiklenmeyi önlemek için kaldırılır.
      if ('onclick' in button && button.onclick) {
        button.onclick = null;
      }
      var input = this.targetInput(button);
      var nextType = visible ? 'text' : 'password';
      if (input && input.type !== nextType) {
        var currentValue = input.value;
        input.type = nextType;
        if (input.value !== currentValue) {
          input.value = currentValue;
        }
      }
      var isNowVisible = Boolean(input && input.type === 'text');
      if (button.setAttribute) {
        button.setAttribute('aria-label', this.labelFor(button, isNowVisible));
      }
      var icon = this.iconNode(button);
      if (icon) {
        var nextIcon = this.iconFor(button, isNowVisible);
        if (nextIcon) icon.className = nextIcon;
        if (icon.setAttribute) icon.setAttribute('aria-hidden', 'true');
      }
    }

    buttons() {
      if (typeof this.doc.querySelectorAll !== 'function') return [];
      return this.doc.querySelectorAll('[data-password-toggle]') || [];
    }

    toggle(button) {
      var input = this.targetInput(button);
      if (!input) return;
      this.applyState(button, input.type === 'password');
    }

    resetAll() {
      var list = this.buttons();
      for (var i = 0; i < list.length; i += 1) {
        this.applyState(list[i], false);
      }
    }

    findToggleButton(target) {
      if (!target || typeof target !== 'object') return null;
      if (typeof target.closest === 'function') {
        return target.closest('[data-password-toggle]');
      }
      var cursor = target;
      while (cursor) {
        if (cursor.hasAttribute && cursor.hasAttribute('data-password-toggle')) return cursor;
        cursor = cursor.parentElement || cursor.parentNode || null;
      }
      return null;
    }

    findLink(target) {
      if (!target || typeof target !== 'object') return null;
      if (typeof target.closest === 'function') {
        return target.closest('a[href]');
      }
      var cursor = target;
      while (cursor) {
        if (cursor.tagName === 'A' && cursor.hasAttribute && cursor.hasAttribute('href')) return cursor;
        cursor = cursor.parentElement || cursor.parentNode || null;
      }
      return null;
    }

    observePageId() {
      if (this.observing || !this.doc.body) return;
      var Observer = (this.win && this.win.MutationObserver) || (typeof MutationObserver === 'function' ? MutationObserver : null);
      if (!Observer) return;
      var self = this;
      var observer = new Observer(function () {
        self.resetAll();
      });
      observer.observe(this.doc.body, { attributes: true, attributeFilter: ['data-page-id'] });
      this.observing = true;
    }

    bind() {
      var self = this;

      if (typeof this.doc.addEventListener === 'function') {
        this.doc.addEventListener('click', function (event) {
          var button = self.findToggleButton(event && event.target);
          if (button) {
            if (button.disabled || (button.getAttribute && button.getAttribute('aria-disabled') === 'true')) return;
            self.toggle(button);
            return;
          }
          if (event && event.defaultPrevented) return;
          var link = self.findLink(event && event.target);
          if (link && (!link.getAttribute || link.getAttribute('aria-disabled') !== 'true')) {
            self.resetAll();
          }
        });

        this.doc.addEventListener('submit', function (event) {
          if (event && event.defaultPrevented) return;
          self.resetAll();
        });

        this.doc.addEventListener('reset', function () {
          self.resetAll();
        });

        this.doc.addEventListener('visibilitychange', function () {
          self.resetAll();
        });

        if (this.doc.readyState === 'loading') {
          this.doc.addEventListener('DOMContentLoaded', function () {
            self.observePageId();
            self.resetAll();
          });
        }
      }

      if (this.win && typeof this.win.addEventListener === 'function') {
        var reset = function () { self.resetAll(); };
        this.win.addEventListener('pagehide', reset);
        this.win.addEventListener('pageshow', reset);
        this.win.addEventListener('beforeunload', reset);
        this.win.addEventListener('unload', reset);
        this.win.addEventListener('popstate', reset);
        this.win.addEventListener('hashchange', reset);
        this.win.addEventListener('blur', function (event) {
          if (!event || !event.target || event.target === self.win || event.target === self.doc) {
            self.resetAll();
          }
        });
      }

      this.observePageId();
      this.resetAll();
    }
  }

  if (root && root.hasAttribute && root.hasAttribute(GUARD_ATTR)) {
    if (document.__atPasswordVisibility) {
      document.__atPasswordVisibility.observePageId();
      document.__atPasswordVisibility.resetAll();
    }
    return;
  }
  if (root && root.setAttribute) {
    root.setAttribute(GUARD_ATTR, '');
  }

  var win = typeof window !== 'undefined' ? window : null;
  var controller = new PasswordVisibilityController(document, win);
  document.__atPasswordVisibility = controller;
  controller.bind();
})();
