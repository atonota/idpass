<#ftl output_format="plainText">
${realmName}

${msg(subjectKey, daysRemaining, reason)}

<#if messageKey == "customMessage">
${customMessage}
<#else>
${msg("atNoticeHello", user.firstName!user.username)}

${msg(messageKey, daysRemaining, reason)}
<#if daysRemaining gt 0>

${msg("accountNotificationTimeRemaining", daysRemaining)}
</#if>
</#if>

${msg("accountNotificationQuestions", realmName)}
