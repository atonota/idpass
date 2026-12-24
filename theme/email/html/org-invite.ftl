<#import "template.ftl" as layout>
<@layout.actionEmail
  title=msg("atInviteTitle", organization.name)
  link=link
  label=msg("atInviteButton")
  expiry=msg("atExpiry", linkExpirationFormatter(linkExpiration))
  note=msg("atInviteNote")>
<#if firstName?? && lastName??>
<@layout.paragraph>${msg("atInviteHello", firstName, lastName)}</@layout.paragraph>
</#if>
<@layout.paragraph>${msg("atInviteIntro", organization.name, realmName)}</@layout.paragraph>
</@layout.actionEmail>
