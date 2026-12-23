<#--
  ATONOTA: Source Keycloak 26.8.2, keycloak.v2/login/login-password.ftl.
  One difference: the form holds a hidden username field.
  The macro is in account-field.ftl. Reason: AJA-648.
-->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#import "passkeys.ftl" as passkeys>
<#import "account-field.ftl" as account>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('password'); section>
<!-- template: login-password.ftl -->
    <#if section = "header">
        ${msg("doLogIn")}
    <#elseif section = "form">
        <div id="at-form">
            <div id="at-form-wrapper">
                <form id="at-form-login" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post" novalidate="novalidate"
                      data-at-required="password" data-at-empty-password="${msg("atEmptyPassword")}">
                    <@account.usernameField/>
                    <@field.password name="password" label=msg("password") forgotPassword=realm.resetPasswordAllowed autofocus=true autocomplete="current-password" />
                    <@buttons.loginButton />
                </form>
            </div>
        </div>
        <@passkeys.conditionalUIData />
    </#if>

</@layout.registrationLayout>
