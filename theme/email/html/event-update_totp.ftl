<#import "template.ftl" as layout>
<@layout.noticeEmail
  title=msg("atTotpUpdatedTitle")
  note=msg("atChangeNote")>
<@layout.paragraph>${msg("atTotpUpdatedIntro", realmName)}</@layout.paragraph>
<@layout.eventFacts event=event />
</@layout.noticeEmail>
