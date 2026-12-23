<#--
  ATONOTA: Cloudflight magic link email sign-in form for Keycloak 26.8.2 (white label, "at-" prefix).
  No password field is rendered. When the authenticator clears auth context, (auth.attemptedUsername)!''
  safely defaults to an empty value.
-->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayInfo=false displayMessage=!messagesPerField.existsError('username'); section>
<!-- template: email-login.ftl -->
    <#if section = "header">
        ${msg("magiclink-display-name")}
    <#elseif section = "form">
        <p class="at-intro">${msg("magiclink-help-text")}</p>
        <div id="at-form">
          <div id="at-form-wrapper">
            <form id="at-email-login-form" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post" novalidate="novalidate"
                  data-at-required="username" data-at-empty-username="${msg("atEmptyEmail")}">
                <@field.input name="username" label=msg("email") value=(auth.attemptedUsername)!'' autofocus=true autocomplete="email" />

                <@buttons.actionGroup>
                  <@buttons.button id="at-login" name="login" label="doSubmit"/>
                  <@buttons.buttonLink href=url.loginRestartFlowUrl label="backToLogin"/>
                </@buttons.actionGroup>
            </form>
          </div>
        </div>
    </#if>
</@layout.registrationLayout>
