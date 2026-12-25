<#--
  Atonota giriş şablonu. Kaynak: Keycloak 26.8.2, keycloak.v2/login/template.ftl.
  Temel şablondan farklar "ATONOTA" notuyla işaretlidir:
  1. Sayfa simgesi temanın kendi SVG dosyasıdır.
  2. Kartın en üstünde marka işareti ve realm'in görünen adı durur. Marka adı şablona yazılmaz.
     Ayrı bir başlık bölgesi yoktur. Bütün içerik tek main bölgesindedir.
  3. Dil seçimi işletim sisteminin açılır listesi değildir. Kartın altında bağlantı listesidir.
  4. Girişi başlatan e-posta adresi düz metindir. Baştan başlama bağlantısı yazıyla görünür.
  5. White label (AJA-5436): stock class names carry the "at-" prefix, and the ids of this template
     start with "at-". The body id is "at-page". The import map loads its module from this theme.
     The rename list is in login-style/build.sh.
  6. Logo uygulamaya göre seçilir. Kayıtlı istemcinin "idpass.brand" değeri temadaki logoyu seçer (ID-70).
  7. Giriş yardımı doğrulanmış kurum kaydından seçilir; genel destek seçeneği korunur (ID-73).
  Keycloak sürümü değişince bu dosyayı yeni temel şablonla karşılaştırın.
-->
<#import "field.ftl" as field>
<#import "footer.ftl" as loginFooter>
<#import "theme-resources.ftl" as themeResourceTags>
<#macro username>
  <#assign label>
    <#if !realm.loginWithEmailAllowed>${msg("username")}<#elseif !realm.registrationEmailAsUsername>${msg("usernameOrEmail")}<#else>${msg("email")}</#if>
  </#assign>
  <#-- ATONOTA 4: adres düz metindir ve alt satıra iner. Baştan başlama bağlantısı yazıyla görünür. -->
  <div class="at-attempted">
    <div class="at-attempted__text">
      <span class="at-attempted__label">${label}</span>
      <span id="at-attempted-username" class="at-attempted__value">${auth.attemptedUsername}</span>
    </div>
    <a id="reset-login" class="at-attempted__restart" href="${url.loginRestartFlowUrl}" data-at-standalone>${msg("restartLoginTooltip")}</a>
  </div>
</#macro>

<#macro registrationLayout bodyClass="" displayInfo=false displayMessage=true displayRequiredFields=false>
<!DOCTYPE html>
<html class="${properties.kcHtmlClass!}" lang="${lang}"<#if realm.internationalizationEnabled> dir="${(locale.rtl)?then('rtl','ltr')}"</#if>>

<head>
    <meta charset="utf-8">
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
    <meta name="color-scheme" content="light${darkMode?then(' dark', '')}">
    <meta name="viewport" content="width=device-width, initial-scale=1">

    <#if properties.meta?has_content>
        <#list properties.meta?split(' ') as meta>
            <meta name="${meta?split('==')[0]}" content="${meta?split('==')[1]}"/>
        </#list>
    </#if>
    <title>${title!}</title>
    <#if themeResources?? && themeResources.favicons?has_content>
        <@themeResourceTags.renderFavicons themeResources.favicons url.resourcesPath />
    <#else>
        <#-- ATONOTA 1 -->
        <link rel="icon" type="image/svg+xml" href="${url.resourcesPath}/img/favicon.svg" />
    </#if>
    <#if themeResources?? && themeResources.stylesCommon?has_content>
        <@themeResourceTags.renderStyles themeResources.stylesCommon url.resourcesCommonPath />
    <#elseif properties.stylesCommon?has_content>
        <#list properties.stylesCommon?split(' ') as style>
            <link href="${url.resourcesCommonPath}/${style}" rel="stylesheet" />
        </#list>
    </#if>
    <#if themeResources?? && themeResources.styles?has_content>
        <@themeResourceTags.renderStyles themeResources.styles url.resourcesPath />
    <#elseif properties.styles?has_content>
        <#list properties.styles?split(' ') as style>
            <link href="${url.resourcesPath}/${style}" rel="stylesheet" />
        </#list>
    </#if>
    <script type="importmap">
        {
            "imports": {
                "rfc4648": "${url.resourcesPath}/js/rfc4648.js"
            }
        }
    </script>
    <#if darkMode>
      <script type="module" async blocking="render">
          <#outputformat "JavaScript">
          const DARK_MODE_CLASS = ${properties.kcDarkModeClass?c};
          const mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");

          updateDarkMode(mediaQuery.matches);
          mediaQuery.addEventListener("change", (event) => updateDarkMode(event.matches));

          function updateDarkMode(isEnabled) {
            const { classList } = document.documentElement;

            if (isEnabled) {
              classList.add(DARK_MODE_CLASS);
            } else {
              classList.remove(DARK_MODE_CLASS);
            }
          }
          </#outputformat>
      </script>
    </#if>
    <#if themeResources?? && themeResources.scripts?has_content>
        <@themeResourceTags.renderScripts themeResources.scripts url.resourcesPath "text/javascript" />
    <#elseif properties.scripts?has_content>
        <#list properties.scripts?split(' ') as script>
            <script src="${url.resourcesPath}/${script}" type="text/javascript"></script>
        </#list>
    </#if>
    <#if scripts??>
        <#list scripts as script>
            <script src="${script}" type="text/javascript"></script>
        </#list>
    </#if>
    <script type="module" src="${url.resourcesPath}/js/passwordVisibility.js"></script>
    <script type="module">
        <#outputformat "JavaScript">
        import { startSessionPolling } from ${(url.resourcesPath + "/js/authChecker.js")?c};

        startSessionPolling(
            ${url.ssoLoginInOtherTabsUrl?c}
        );
        </#outputformat>
    </script>
    <script type="module">
        document.addEventListener("click", (event) => {
            const link = event.target.closest("a[data-once-link]");

            if (!link) {
                return;
            }

            if (link.getAttribute("aria-disabled") === "true") {
                event.preventDefault();
                return;
            }

            const { disabledClass } = link.dataset;

            if (disabledClass) {
                link.classList.add(...disabledClass.trim().split(/\s+/));
            }

            link.setAttribute("role", "link");
            link.setAttribute("aria-disabled", "true");
        });
    </script>
    <#if authenticationSession??>
        <script type="module">
             <#outputformat "JavaScript">
            import { checkAuthSession } from ${(url.resourcesPath + "/js/authChecker.js")?c};

            checkAuthSession(
                ${authenticationSession.authSessionIdHash?c}
            );
            </#outputformat>
        </script>
    </#if>
    <script>
      // Workaround for https://bugzilla.mozilla.org/show_bug.cgi?id=1404468
      const isFirefox = true;
    </script>
</head>

<body id="at-page" class="${properties.kcBodyClass!}" data-page-id="login-${pageId}">
<#-- ID-66: identity-announce.js writes a server error here once. The region is empty when the page loads. -->
<div id="at-announce" class="at-announce" role="alert" aria-atomic="true"></div>
<div class="${properties.kcLogin!}">
  <div class="${properties.kcLoginContainer!}">
    <main class="${properties.kcLoginMain!}">
        <#-- ATONOTA 3: the language choice opens the card. At the bottom it sat under the iPhone Safari bar and a tap did not reach it. -->
        <#if realm.internationalizationEnabled && locale.supported?size gt 1>
        <nav class="at-locale" aria-label="${msg("atLocaleLabel")}">
          <ul class="at-locale__list" role="list">
            <#-- Önce seçili dil, sonra öteki diller ada göre sıralı yazılır. -->
            <#list locale.supported?sort_by("label") as l>
              <#if l.languageTag == locale.currentLanguageTag>
              <li>
                <a id="at-locale-${l.languageTag}" class="at-locale__link" href="${l.url}" lang="${l.languageTag}" hreflang="${l.languageTag}" data-at-standalone aria-current="true">${l.label}</a>
              </li>
              </#if>
            </#list>
            <#list locale.supported?sort_by("label") as l>
              <#if l.languageTag != locale.currentLanguageTag>
              <li>
                <a id="at-locale-${l.languageTag}" class="at-locale__link" href="${l.url}" lang="${l.languageTag}" hreflang="${l.languageTag}" data-at-standalone>${l.label}</a>
              </li>
              </#if>
            </#list>
          </ul>
        </nav>
        </#if>
      <#-- ATONOTA 2: marka, dil seçiminden hemen sonra gelir. Bütün içerik tek main bölgesindedir (AJA-1125).
           İşaret, marka adının ilk harfidir. Ad ve harf realm'in görünen adından gelir, şablona yazılmaz. -->
      <#assign atBrandName = (realm.displayName!"")?trim>
      <#if !atBrandName?has_content><#assign atBrandName = realm.name></#if>
      <#-- ATONOTA 6 (ID-70): the registered client chooses its logo with the "idpass.brand" attribute.
           The value is only a key. The logo file comes from this theme's "atBrandLogo.<key>" property.
           A logo address from the client or the request is never used. Unknown key: base mark. -->
      <#assign atBrandKey = "">
      <#if client?? && client.attributes??><#assign atBrandKey = (client.attributes["idpass.brand"])!""></#if>
      <#assign atBrandLogo = "">
      <#if atBrandKey?matches("[a-z0-9][a-z0-9-]{0,31}")><#assign atBrandLogo = (properties["atBrandLogo." + atBrandKey])!""></#if>
      <div id="at-header-wrapper" class="at-brand"<#if atBrandLogo?has_content> data-at-brand="${atBrandKey}"</#if>>
        <#if atBrandLogo?has_content>
        <img id="at-brand-logo" class="at-brand__logo" src="${url.resourcesPath}/${atBrandLogo}" alt="" aria-hidden="true">
        <#else>
        <span class="at-brand__mark" aria-hidden="true">${atBrandName?substring(0, 1)?upper_case}</span>
        </#if>
        <span class="at-brand__name">${atBrandName}</span>
      </div>
      <div class="${properties.kcLoginMainHeader!}">
        <h1 class="${properties.kcLoginMainTitle!}" id="at-page-title"><#nested "header"></h1>
      </div>
      <div class="${properties.kcLoginMainBody!}">
        <#if !(auth?has_content && auth.showUsername() && !auth.showResetCredentials())>
            <#if displayRequiredFields>
                <div class="${properties.kcContentWrapperClass!}">
                    <div class="${properties.kcLabelWrapperClass!} subtitle">
                        <span class="${properties.kcInputHelperTextItemTextClass!}">
                          <span class="${properties.kcInputRequiredClass!}">*</span> ${msg("requiredFields")}
                        </span>
                    </div>
                </div>
            </#if>
        <#else>
            <#if displayRequiredFields>
                <div class="${properties.kcContentWrapperClass!}">
                    <div class="${properties.kcLabelWrapperClass!} subtitle">
                        <span class="${properties.kcInputHelperTextItemTextClass!}">
                          <span class="${properties.kcInputRequiredClass!}">*</span> ${msg("requiredFields")}
                        </span>
                    </div>
                    <div class="${properties.kcFormClass} ${properties.kcContentWrapperClass}">
                        <#nested "show-username">
                        <@username />
                    </div>
                </div>
            <#else>
                <div class="${properties.kcFormClass} ${properties.kcContentWrapperClass}">
                  <#nested "show-username">
                  <@username />
                </div>
            </#if>
        </#if>

        <#-- App-initiated actions should not see warning messages about the need to complete the action -->
        <#-- during login.                                                                               -->
        <#if displayMessage && message?has_content && (message.type != 'warning' || !isAppInitiatedAction??)>
            <div class="${properties.kcAlertClass!} at-m-${(message.type = 'error')?then('danger', message.type)}"<#if message.type = 'error'> role="alert"</#if>>
                <div class="${properties.kcAlertIconClass!}">
                    <#if message.type = 'success'><span class="${properties.kcFeedbackSuccessIcon!}"></span></#if>
                    <#if message.type = 'warning'><span class="${properties.kcFeedbackWarningIcon!}"></span></#if>
                    <#if message.type = 'error'><span class="${properties.kcFeedbackErrorIcon!}"></span></#if>
                    <#if message.type = 'info'><span class="${properties.kcFeedbackInfoIcon!}"></span></#if>
                </div>
                <span class="${properties.kcAlertTitleClass!} at-feedback-text">${message.summary}</span>
            </div>
        </#if>

        <#nested "form">

        <#if auth?has_content && auth.showTryAnotherWayLink()>
          <form id="at-select-try-another-way-form" action="${url.loginAction}" method="post" novalidate="novalidate">
              <input type="hidden" name="tryAnotherWay" value="on"/>
              <button id="try-another-way" type="submit"
                  class="${properties.kcButtonSecondaryClass} ${properties.kcButtonBlockClass} ${properties.kcMarginTopClass}">
                    ${msg("doTryAnotherWay")}
              </button>
          </form>
        </#if>

        <#if switchOrganizationEnabled?? && switchOrganizationEnabled>
          <form id="at-switch-organization-form" action="${url.loginAction}" method="post" novalidate="novalidate">
              <input type="hidden" name="switchOrganization" value="true"/>
              <button id="switch-organization" type="submit"
                  class="${properties.kcButtonSecondaryClass} ${properties.kcButtonBlockClass} ${properties.kcMarginTopClass}">
                    ${msg("doSwitchOrganization")}
              </button>
          </form>
        </#if>

          <div class="${properties.kcLoginMainFooter!}">
              <#nested "socialProviders">

              <#if displayInfo>
                  <div id="at-info" class="${properties.kcLoginMainFooterBand!} ${properties.kcFormClass}">
                      <div id="at-info-wrapper" class="${properties.kcLoginMainFooterBandItem!}">
                          <#nested "info">
                      </div>
                  </div>
              </#if>
          </div>
      </div>

        <div class="${properties.kcLoginMainFooter!}">
            <@loginFooter.content/>
        </div>

    </main>
  </div>
</div>
</body>
</html>
</#macro>
