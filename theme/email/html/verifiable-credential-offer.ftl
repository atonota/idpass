<#import "template.ftl" as layout>
<@layout.actionEmail
  title=msg("atOfferTitle")
  link=link
  label=msg("atOfferButton")
  expiry=msg("atExpiry", linkExpirationFormatter(linkExpiration))
  note=msg("atOfferNote")>
<@layout.paragraph>${msg("atOfferIntro", realmName, credentialScopeDisplayName)}</@layout.paragraph>
<@layout.paragraph>${msg("atOfferWallet")}</@layout.paragraph>
</@layout.actionEmail>
