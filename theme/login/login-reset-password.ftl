<#--
  ATONOTA: Source Keycloak 26.8.2, keycloak.v2/login/login-reset-password.ftl.
  Differences:
  1. Stock class names carry the "at-" prefix of this theme (AJA-5436, white label).
     The rename list is in login-style/build.sh.
  2. The account field has autocomplete="username", so password managers fill it (ID-63).
-->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<@layout.registrationLayout displayInfo=true displayMessage=!messagesPerField.existsError('username'); section>
    <#if section = "header">
        ${msg("emailForgotTitle")}
    <#elseif section = "form">
        <#if !realm.loginWithEmailAllowed>
            <#assign atEmptyUsername = msg("atEmptyUsername")>
        <#elseif !realm.registrationEmailAsUsername>
            <#assign atEmptyUsername = msg("atEmptyUsernameOrEmail")>
        <#else>
            <#assign atEmptyUsername = msg("atEmptyEmail")>
        </#if>
        <form id="at-reset-password-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post" novalidate="novalidate"
              data-at-required="username" data-at-empty-username="${atEmptyUsername}">
            <#assign label>
                <#if !realm.loginWithEmailAllowed>${msg("username")}<#elseif !realm.registrationEmailAsUsername>${msg("usernameOrEmail")}<#else>${msg("email")}</#if>
            </#assign>
            <@field.input name="username" label=label value=auth.attemptedUsername!'' autofocus=true autocomplete="username" />

            <@buttons.actionGroup>
              <@buttons.button id="at-form-buttons" label="doSubmit"/>
              <@buttons.buttonLink href=url.loginUrl label="backToLogin"/>
            </@buttons.actionGroup>

        </form>
    <#elseif section = "info" >
        <span class="${properties.kcLoginMainFooterHelperText!}">
            <#if realm.duplicateEmailsAllowed>
                ${msg("emailInstructionUsername")}
            <#else>
                ${msg("emailInstruction")}
            </#if>
        </span>
    </#if>
</@layout.registrationLayout>