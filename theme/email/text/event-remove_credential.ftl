<#ftl output_format="plainText">
${realmName}
<#-- Bilinmeyen yöntem adı ileti anahtarı olarak görünmesin. -->
<#assign credentialKey = "atCredential." + (event.getDetail("credential_type")!"unknown")>
<#assign credentialLabel = msg(credentialKey)>
<#if credentialLabel == credentialKey><#assign credentialLabel = msg("atCredential.unknown")></#if>

${msg("atCredentialRemovedTitle")}

${msg("atCredentialRemovedIntro", realmName, credentialLabel)}

${msg("atWhen", event.date)}
${msg("atIp", event.ipAddress!"")}

${msg("atChangeNote")}
