<#ftl output_format="plainText">
${realmName}

${msg("atOfferTitle")}

${msg("atOfferIntro", realmName, credentialScopeDisplayName)}

${msg("atOfferWallet")}

${link}

${msg("atExpiry", linkExpirationFormatter(linkExpiration))}

${msg("atOfferNote")}
