<#--
  ATONOTA: Theme macro that replaces keycloak.v2/login/password-validation.ftl (ID-76).
  register.ftl and login-update-password.ftl call the same two macros as the stock theme.
  The stock version only shows an error after the field changes. This version shows the realm's
  active password rules under the field before the person types, and marks each rule as met or missing.

  The rules come from Keycloak: "passwordPolicies" holds the realm's active password policy.
  The page writes the policy and the message texts into data attributes, so the theme escapes them as HTML.
  js/identity-password-rules.js builds the list and maps a server field error to its rule.
  Keycloak alone checks the password on submit. The script does not store or send it.
-->
<#macro templates>
</#macro>

<#macro script field="">
    <#assign atPolicies = passwordPolicies!{}>
    <#assign atPolicyNames = []>
    <#attempt>
        <#assign atPolicyNames = atPolicies?keys>
    <#recover>
        <#assign atPolicyNames = []>
    </#attempt>
    <#assign atPolicyText = "">
    <#list atPolicyNames as atName>
        <#assign atValue = atPolicies[atName]!"">
        <#if atValue?is_number>
            <#assign atPolicyText = atPolicyText + " " + atName + "=" + atValue?c>
        <#elseif atValue?is_string && atValue?matches("[0-9]+")>
            <#assign atPolicyText = atPolicyText + " " + atName + "=" + atValue>
        <#else>
            <#assign atPolicyText = atPolicyText + " " + atName>
        </#if>
    </#list>
    <#if atPolicyText?has_content>
        <div id="at-password-rules-${field}" hidden
             data-at-field="${field}"
             data-at-policies="${atPolicyText?trim}"
             data-at-title="${msg("atPasswordRules")}"
             data-at-met="${msg("atPasswordRuleMet")}"
             data-at-missing="${msg("atPasswordRuleMissing")}"
             data-at-text-length="${msg("atPasswordRuleLength")}"
             data-at-text-maxlength="${msg("atPasswordRuleMaxLength")}"
             data-at-text-lowercase="${msg("atPasswordRuleLowerCase")}"
             data-at-text-uppercase="${msg("atPasswordRuleUpperCase")}"
             data-at-text-digits="${msg("atPasswordRuleDigits")}"
             data-at-text-specialchars="${msg("atPasswordRuleSpecialChars")}"
             data-at-text-notemail="${msg("atPasswordRuleNotEmail")}"
             data-at-error-length="${msg("invalidPasswordMinLengthMessage")}"
             data-at-error-maxlength="${msg("invalidPasswordMaxLengthMessage")}"
             data-at-error-lowercase="${msg("invalidPasswordMinLowerCaseCharsMessage")}"
             data-at-error-uppercase="${msg("invalidPasswordMinUpperCaseCharsMessage")}"
             data-at-error-digits="${msg("invalidPasswordMinDigitsMessage")}"
             data-at-error-specialchars="${msg("invalidPasswordMinSpecialCharsMessage")}"
             data-at-error-notusername="${msg("invalidPasswordNotUsernameMessage")}"
             data-at-error-notemail="${msg("invalidPasswordNotEmailMessage")}"></div>
        <script type="module">
            import { mount } from "${url.resourcesPath}/js/identity-password-rules.js";
            mount(document, "${field}");
        </script>
    </#if>
</#macro>
