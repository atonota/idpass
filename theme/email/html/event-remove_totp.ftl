<#import "template.ftl" as layout>
<@layout.noticeEmail
  title=msg("atTotpRemovedTitle")
  note=msg("atChangeNote")>
<@layout.paragraph>${msg("atTotpRemovedIntro", realmName)}</@layout.paragraph>
<@layout.eventFacts event=event />
</@layout.noticeEmail>
