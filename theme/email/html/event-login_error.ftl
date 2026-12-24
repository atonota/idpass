<#import "template.ftl" as layout>
<@layout.noticeEmail
  title=msg("atLoginErrorTitle")
  note=msg("atLoginErrorNote")>
<@layout.paragraph>${msg("atLoginErrorIntro", realmName)}</@layout.paragraph>
<@layout.eventFacts event=event />
</@layout.noticeEmail>
