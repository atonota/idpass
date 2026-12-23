<#--
  ATONOTA: Source Keycloak 26.8.2, keycloak.v2/login/login-username.ftl.
  One difference: stock class names carry the "at-" prefix and the ids start with "at-" (AJA-5436, white label).
  The rename list is in login-style/build.sh.
-->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#import "social-providers.ftl" as identityProviders>
<#import "passkeys.ftl" as passkeys>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('username') displayInfo=(realm.password && realm.registrationAllowed && !registrationDisabled??); section>
<!-- template: login-username.ftl -->

    <#if section = "header">
        ${msg("loginAccountTitle")}
    <#elseif section = "form">
        <#if !realm.loginWithEmailAllowed>
            <#assign atEmptyUsername = msg("atEmptyUsername")>
        <#elseif !realm.registrationEmailAsUsername>
            <#assign atEmptyUsername = msg("atEmptyUsernameOrEmail")>
        <#else>
            <#assign atEmptyUsername = msg("atEmptyEmail")>
        </#if>
        <#assign atUsernameError = messagesPerField.getFirstError('username')>
        <#if atUsernameError?has_content && !(login.username!'')?has_content && !usernameHidden??>
            <#assign atUsernameError = atEmptyUsername>
        </#if>
        <div id="at-form">
            <div id="at-form-wrapper">
                <#if realm.password>
                    <form id="at-form-login" class="${properties.kcFormClass!}" action="${url.loginAction}"
                          method="post" novalidate="novalidate"
                          data-at-required="username" data-at-empty-username="${atEmptyUsername}">
                        <#if !usernameHidden??>
                            <div class="${properties.kcFormGroupClass!}">
                                <#assign label>
                                    <#if !realm.loginWithEmailAllowed>${msg("username")}<#elseif !realm.registrationEmailAsUsername>${msg("usernameOrEmail")}<#else>${msg("email")}</#if>
                                </#assign>
                                <@field.input name="username" label=label error=atUsernameError value=login.username!'' autofocus=true autocomplete="${(enableWebAuthnConditionalUI?has_content)?then('username webauthn', 'username')}" />
                            </div>
                        </#if>

                        <div class="${properties.kcFormGroupClass!}">
                            <#if realm.rememberMe && !usernameHidden??>
                                <@field.checkbox name="rememberMe" label=msg("rememberMe") value=login.rememberMe?? />
                            </#if>
                        </div>

                        <@buttons.loginButton />
                    </form>
                </#if>
            </div>
        </div>
        <@passkeys.conditionalUIData />

    <#elseif section = "info" >
        <#if realm.password && realm.registrationAllowed && !registrationDisabled??>
            <div id="at-registration">
                <span>${msg("noAccount")} <a href="${url.registrationUrl}">${msg("doRegister")}</a></span>
            </div>
        </#if>
    <#elseif section = "socialProviders" >
        <#if realm.password && social.providers?? && social.providers?has_content>
            <@identityProviders.show social=social />
        </#if>
    </#if>

</@layout.registrationLayout>
