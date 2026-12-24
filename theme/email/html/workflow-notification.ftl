<#import "template.ftl" as layout>
<@layout.noticeEmail
  title=msg(subjectKey, daysRemaining, reason)
  note=msg("accountNotificationQuestions", realmName)>
<#if messageKey == "customMessage">
<@layout.paragraph>${customMessage}</@layout.paragraph>
<#else>
<@layout.paragraph>${msg("atNoticeHello", user.firstName!user.username)}</@layout.paragraph>
<@layout.paragraph>${msg(messageKey, daysRemaining, reason)}</@layout.paragraph>
<#if daysRemaining gt 0>
<@layout.paragraph>${msg("accountNotificationTimeRemaining", daysRemaining)}</@layout.paragraph>
</#if>
</#if>
</@layout.noticeEmail>
