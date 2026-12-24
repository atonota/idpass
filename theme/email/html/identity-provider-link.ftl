<#import "template.ftl" as layout>
<@layout.actionEmail
  title=msg("atLinkTitle", identityProviderDisplayName)
  link=link
  label=msg("atLinkButton")
  expiry=msg("atExpiry", linkExpirationFormatter(linkExpiration))
  note=msg("atLinkNote")>
<@layout.paragraph>${msg("atLinkIntro", identityProviderDisplayName, realmName)}</@layout.paragraph>
<@layout.paragraph>${msg("atLinkUser", identityProviderDisplayName, identityProviderContext.username)}</@layout.paragraph>
<@layout.paragraph>${msg("atLinkAsk")}</@layout.paragraph>
</@layout.actionEmail>
