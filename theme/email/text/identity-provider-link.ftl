<#ftl output_format="plainText">
${realmName}

${msg("atLinkTitle", identityProviderDisplayName)}

${msg("atLinkIntro", identityProviderDisplayName, realmName)}

${msg("atLinkUser", identityProviderDisplayName, identityProviderContext.username)}

${msg("atLinkAsk")}

${link}

${msg("atExpiry", linkExpirationFormatter(linkExpiration))}

${msg("atLinkNote")}
