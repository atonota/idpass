<#--
  ATONOTA (ID-73): Organization sign-in help.
  The organization key comes only from a verified server record: Keycloak's resolved organization
  alias or the registered client's "idpass.organization" attribute. User-supplied or request addresses
  are never read. Every help link comes from a verified "https://" entry in theme.properties
  ("atLoginHelp.<org>" and "atLoginHelp.default"), and the general support option stays available.
-->
<#macro content>
  <#assign atHelpPattern = "https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?#&=+%-]*)?">
  <#assign atOrgKey = "">
  <#if organization?? && organization.alias??>
    <#assign atOrgKey = (organization.alias!"")?trim>
  </#if>
  <#if !atOrgKey?has_content && client?? && client.attributes??>
    <#assign atOrgKey = ((client.attributes["idpass.organization"])!"")?trim>
  </#if>
  <#assign atOrgHelp = "">
  <#if atOrgKey != "default" && atOrgKey?matches("[A-Za-z0-9][A-Za-z0-9_-]{0,63}")>
    <#assign atCandidateOrgHelp = ((properties["atLoginHelp." + atOrgKey])!"")?trim>
    <#if atCandidateOrgHelp?matches(atHelpPattern)>
      <#assign atOrgHelp = atCandidateOrgHelp>
    </#if>
  </#if>
  <#assign atDefaultHelp = "">
  <#assign atCandidateDefaultHelp = ((properties["atLoginHelp.default"])!"")?trim>
  <#if atCandidateDefaultHelp?matches(atHelpPattern)>
    <#assign atDefaultHelp = atCandidateDefaultHelp>
  </#if>
  <#if atOrgHelp?has_content || atDefaultHelp?has_content>
  <nav id="at-login-help-nav" class="at-help" aria-label="${msg("atLoginHelpLabel")}">
    <ul class="at-help__list" role="list">
      <#if atOrgHelp?has_content>
      <li>
        <a id="at-org-login-help" class="at-help__link" href="${atOrgHelp}" rel="noopener noreferrer" data-at-org="${atOrgKey}" data-at-standalone>${msg("atOrgLoginHelp")}</a>
      </li>
      </#if>
      <#if atDefaultHelp?has_content && atDefaultHelp != atOrgHelp>
      <li>
        <a id="at-login-help" class="at-help__link" href="${atDefaultHelp}" rel="noopener noreferrer" data-at-standalone>${msg("atLoginHelp")}</a>
      </li>
      </#if>
    </ul>
  </nav>
  </#if>
</#macro>
