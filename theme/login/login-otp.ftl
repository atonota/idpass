<#--
  ATONOTA: Source Keycloak 26.8.2, keycloak.v2/login/login-otp.ftl.
  Difference: the code field is written here instead of field.input (ID-65).
  The field keeps type="text", so a leading zero stays. The length comes from otpDigits in theme.properties.
  identity-form.js reads a pasted code as one value and stops a short or empty code before sending.
-->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('totp'); section>
<!-- template: login-otp.ftl -->

    <#if section="header">
        ${msg("doLogIn")}
    <#elseif section="form">
        <form id="kc-otp-login-form" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post" data-at-required="otp" data-at-empty-otp="${msg("missingTotpMessage")}" data-at-short-otp="${msg("atShortOtp", properties.otpDigits)}">
            <input id="selectedCredentialId" type="hidden" name="selectedCredentialId" value="${otpLogin.selectedCredentialId!''}">
            <#if otpLogin.userOtpCredentials?size gt 1>
                <div class="${properties.kcFormGroupClass!}">
                    <div class="${properties.kcInputWrapperClass!}">
                        <#list otpLogin.userOtpCredentials as otpCredential>
                            <div id="kc-otp-credential-${otpCredential?index}" class="${properties.kcLoginOTPListClass!}"
                                    onclick="toggleOTP(${otpCredential?index}, '${otpCredential.id}')">
                                <span class="${properties.kcLoginOTPListItemHeaderClass!}">
                                    <span class="${properties.kcLoginOTPListItemIconBodyClass!}">
                                      <i class="${properties.kcLoginOTPListItemIconClass!}" aria-hidden="true"></i>
                                    </span>
                                    <span class="${properties.kcLoginOTPListItemTitleClass!}">${otpCredential.userLabel}</span>
                                </span>
                            </div>
                        </#list>
                    </div>
                </div>
            </#if>

            <#assign otpError=messagesPerField.get('totp')>
            <@field.group name="otp" label=msg("loginOtpOneTime") error=otpError required=true>
                <span class="${properties.kcInputClass} <#if otpError?has_content>${properties.kcError}</#if>">
                    <input id="otp" name="otp" value="" type="text" autocomplete="one-time-code" inputmode="numeric" maxlength="${properties.otpDigits}" data-at-code-length="${properties.otpDigits}" autofocus aria-invalid="<#if otpError?has_content>true</#if>">
                    <@field.errorIcon error=otpError/>
                </span>
            </@field.group>

            <@buttons.loginButton />
        </form>
        <script>
            <#outputformat "JavaScript">
            function toggleOTP(index, value) {
                // select the clicked OTP credential
                document.getElementById("selectedCredentialId").value = value;
                // remove selected class from all OTP credentials
                Array.from(document.getElementsByClassName(${properties.kcLoginOTPListSelectedClass!?c})).map(i => i.classList.remove(${properties.kcLoginOTPListSelectedClass!?c}));
                // add selected class to the clicked OTP credential
                document.getElementById("kc-otp-credential-" + index).classList.add(${properties.kcLoginOTPListSelectedClass!?c});
            }
            </#outputformat>
        </script>
    </#if>
</@layout.registrationLayout>
