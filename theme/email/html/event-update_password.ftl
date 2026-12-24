<#import "template.ftl" as layout>
<@layout.noticeEmail
  title=msg("atPasswordUpdatedTitle")
  note=msg("atChangeNote")>
<@layout.paragraph>${msg("atPasswordUpdatedIntro", realmName)}</@layout.paragraph>
<@layout.eventFacts event=event />
</@layout.noticeEmail>
