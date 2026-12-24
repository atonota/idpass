<#import "template.ftl" as layout>
<#-- Bilinmeyen yöntem adı ileti anahtarı olarak görünmesin. -->
<#assign credentialKey = "atCredential." + (event.getDetail("credential_type")!"unknown")>
<#assign credentialLabel = msg(credentialKey)>
<#if credentialLabel == credentialKey><#assign credentialLabel = msg("atCredential.unknown")></#if>
<@layout.noticeEmail
  title=msg("atCredentialRemovedTitle")
  note=msg("atChangeNote")>
<@layout.paragraph>${msg("atCredentialRemovedIntro", realmName, credentialLabel)}</@layout.paragraph>
<@layout.eventFacts event=event />
</@layout.noticeEmail>
