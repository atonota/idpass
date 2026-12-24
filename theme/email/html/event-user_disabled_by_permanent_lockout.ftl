<#import "template.ftl" as layout>
<@layout.noticeEmail
  title=msg("atLockPermTitle")
  note=msg("atLockPermNote")>
<@layout.paragraph>${msg("atLockPermIntro", realmName)}</@layout.paragraph>
<p style="margin:0 0 16px 0;${layout.textQuiet}">${msg("atWhen", event.date)}</p>
</@layout.noticeEmail>
