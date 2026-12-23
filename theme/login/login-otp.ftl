<#--
  ATONOTA: Source Keycloak 26.8.2, keycloak.v2/login/login-otp.ftl.
  Differences (ID-62):
  1. Each OTP device choice is a real <button type="button"> reachable in natural Tab order.
  2. Empty OTP submission keeps focus on the OTP input instead of dropping to document.body.
-->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('totp'); section>
<!-- template: login-otp.ftl -->

    <#if section="header">
        ${msg("doLogIn")}
    <#elseif section="form">
        <form id="kc-otp-login-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post" novalidate="novalidate"
              data-at-required="otp" data-at-empty-otp="${msg("missingTotpMessage")}">
            <input id="selectedCredentialId" type="hidden" name="selectedCredentialId" value="${otpLogin.selectedCredentialId!''}">
            <#if otpLogin.userOtpCredentials?size gt 1>
                <div class="${properties.kcFormGroupClass!}">
                    <div class="${properties.kcInputWrapperClass!}">
                        <#list otpLogin.userOtpCredentials as otpCredential>
                            <#assign isSelected = (otpCredential.id == (otpLogin.selectedCredentialId!''))>
                            <button type="button" id="kc-otp-credential-${otpCredential?index}"
                                    class="${properties.kcLoginOTPListClass!}<#if isSelected> ${properties.kcLoginOTPListSelectedClass!}</#if>"
                                    data-otp-credential-id="${otpCredential.id}"
                                    aria-pressed="${isSelected?c}">
                                <span class="${properties.kcLoginOTPListItemHeaderClass!}">
                                    <span class="${properties.kcLoginOTPListItemIconBodyClass!}">
                                      <i class="${properties.kcLoginOTPListItemIconClass!}" aria-hidden="true"></i>
                                    </span>
                                    <span class="${properties.kcLoginOTPListItemTitleClass!}">${otpCredential.userLabel}</span>
                                </span>
                            </button>
                        </#list>
                    </div>
                </div>
            </#if>

            <@field.input name="otp" label=msg("loginOtpOneTime") autocomplete="one-time-code" fieldName="totp" autofocus=true />

            <@buttons.loginButton />
        </form>
        <script type="module">
            <#outputformat "JavaScript">
            const selectedClass = ${properties.kcLoginOTPListSelectedClass!?c};
            const hiddenInput = document.getElementById("selectedCredentialId");
            const tiles = document.querySelectorAll("[data-otp-credential-id]");
            tiles.forEach((tile) => {
                tile.addEventListener("click", () => {
                    if (hiddenInput) hiddenInput.value = tile.dataset.otpCredentialId || "";
                    tiles.forEach((item) => {
                        if (selectedClass) item.classList.remove(selectedClass);
                        item.setAttribute("aria-pressed", "false");
                    });
                    if (selectedClass) tile.classList.add(selectedClass);
                    tile.setAttribute("aria-pressed", "true");
                });
            });
            </#outputformat>
        </script>
    </#if>
</@layout.registrationLayout>
