<#import "template.ftl" as layout>
<@layout.noticeEmail
  title=msg("atLockTempTitle")
  note=msg("atLockTempNote")>
<@layout.paragraph>${msg("atLockTempIntro", realmName)}</@layout.paragraph>
<p style="margin:0 0 16px 0;${layout.textQuiet}">${msg("atWhen", event.date)}</p>
</@layout.noticeEmail>
