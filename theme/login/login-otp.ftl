<#--
  ATONOTA: Source Keycloak 26.8.2, keycloak.v2/login/login-otp.ftl.
  Difference: the code field is written here instead of field.input (ID-65).
  The field keeps type="text", so a leading zero stays. The length comes from otpDigits in theme.properties.
  identity-form.js reads a pasted code as one value and stops a short or empty code before sending.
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
        <form id="kc-otp-login-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post" data-at-required="otp" data-at-empty-otp="${msg("missingTotpMessage")}" data-at-short-otp="${msg("atShortOtp", properties.otpDigits)}">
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

            <#assign otpError=messagesPerField.get('totp')>
            <@field.group name="otp" label=msg("loginOtpOneTime") error=otpError required=true>
                <span class="${properties.kcInputClass} <#if otpError?has_content>${properties.kcError}</#if>">
                    <input id="otp" name="otp" dir="ltr" value="" type="text" autocomplete="one-time-code" inputmode="numeric" maxlength="${properties.otpDigits}" data-at-code-length="${properties.otpDigits}" autofocus aria-invalid="<#if otpError?has_content>true</#if>">
                    <@field.errorIcon error=otpError/>
                </span>
            </@field.group>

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
