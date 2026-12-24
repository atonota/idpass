<#import "template.ftl" as layout>
<@layout.codeEmail
  title=msg("atCodeTitle")
  code=code
  note=msg("atCodeNote")>
<@layout.paragraph>${msg("atCodeIntro", realmName)}</@layout.paragraph>
</@layout.codeEmail>
