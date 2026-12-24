<#ftl output_format="plainText">
${realmName}

${msg("atInviteTitle", organization.name)}

<#if firstName?? && lastName??>${msg("atInviteHello", firstName, lastName)}

</#if>${msg("atInviteIntro", organization.name, realmName)}

${link}

${msg("atExpiry", linkExpirationFormatter(linkExpiration))}

${msg("atInviteNote")}
