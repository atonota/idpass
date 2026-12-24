<#import "template.ftl" as layout>
<@layout.actionEmail
  title=msg("atEmailUpdateTitle")
  link=link
  label=msg("atEmailUpdateButton")
  expiry=msg("atExpiry", linkExpirationFormatter(linkExpiration))
  note=msg("atEmailUpdateNote")>
<@layout.paragraph>${msg("atEmailUpdateIntro", realmName)}</@layout.paragraph>
<@layout.paragraph>${msg("atEmailUpdateNew", newEmail)}</@layout.paragraph>
</@layout.actionEmail>
