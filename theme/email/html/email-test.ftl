<#import "template.ftl" as layout>
<@layout.noticeEmail
  title=msg("atTestTitle")
  note=msg("atTestNote")>
<@layout.paragraph>${msg("atTestIntro", realmName)}</@layout.paragraph>
</@layout.noticeEmail>
