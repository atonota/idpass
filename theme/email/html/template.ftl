<#--
  Atonota e-posta düzeni. Bütün HTML e-postalar bu dosyadaki makroları kullanır.
  E-posta istemcileri dış stil ve betik yüklemez. Bu yüzden stil satır içidir.
  Dış betik, dış stil, dış yazı tipi ve dış görsel yoktur.
  Görsel değerler aşağıda tek yerde durur. Giriş temasının tokenlarıyla aynıdır.
-->
<#assign
  pageBg = "#f4f5f7"
  cardBg = "#ffffff"
  ink = "#1b1f24"
  quiet = "#4b5563"
  buttonBg = "#00aacc"
  buttonInk = "#1b1f24"
  linkInk = "#006f86"
  brandDot = "#00aacc"
  fontStack = "Outfit, 'Segoe UI', Helvetica, Arial, sans-serif"
  monoStack = "ui-monospace, Menlo, Consolas, 'Courier New', monospace"
  textCode = "font-family:${monoStack};font-size:28px;line-height:1.3;letter-spacing:3px;font-weight:600;color:${ink};"
  cardRadius = "16px"
  buttonRadius = "10px"
  textBody = "font-family:${fontStack};font-size:16px;line-height:24px;color:${ink};"
  textQuiet = "font-family:${fontStack};font-size:14px;line-height:22px;color:${quiet};"
>

<#-- Sayfa çerçevesi: üstte marka, ortada kart, altta güvenlik notu. -->
<#macro frame title="" note="">
<!DOCTYPE html>
<html lang="${locale.language}" dir="${(ltr)?then('ltr','rtl')}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>${title?has_content?then(title, realmName)}</title>
</head>
<body style="margin:0;padding:0;background-color:${pageBg};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:${pageBg};">
<tr>
<td align="center" style="padding:24px 12px 32px 12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;">
<tr>
<td style="padding:0 8px 16px 8px;font-family:${fontStack};font-size:18px;line-height:24px;font-weight:600;color:${ink};">
<span style="display:inline-block;width:8px;height:8px;border:4px solid ${cardBg};border-radius:50%;background-color:${brandDot};vertical-align:middle;box-shadow:0 0 0 3px ${ink};"></span><span style="vertical-align:middle;">&nbsp;&nbsp;${realmName}</span>
</td>
</tr>
<tr>
<td style="padding:28px 20px 28px 20px;background-color:${cardBg};border-radius:${cardRadius};${textBody}">
<#nested>
</td>
</tr>
<tr>
<td style="padding:16px 8px 0 8px;${textQuiet}">
<#if note?has_content>
<p style="margin:0 0 8px 0;${textQuiet}">${note}</p>
</#if>
<p style="margin:0;${textQuiet}">${msg("atSentBy", realmName)}</p>
</td>
</tr>
</table>
</td>
</tr>
</table>
</body>
</html>
</#macro>

<#-- Keycloak'ın öteki hazır e-postaları bu makroyu çağırır. Adı ve imzası değişmez. -->
<#macro emailLayout>
<@frame>
<#nested>
</@frame>
</#macro>

<#macro heading text>
<h1 style="margin:0 0 12px 0;font-family:${fontStack};font-size:24px;line-height:30px;font-weight:600;color:${ink};">${text}</h1>
</#macro>

<#macro paragraph>
<p style="margin:0 0 16px 0;${textBody}"><#nested></p>
</#macro>

<#-- Ana düğme ve altında bağlantının düz hâli. Düğme çalışmazsa kullanıcı adresi kopyalar. -->
<#macro action link label expiry note="">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 20px 0;">
<tr>
<td align="center" style="background-color:${buttonBg};border-radius:${buttonRadius};">
<a href="${link}" style="display:block;padding:14px 16px;font-family:${fontStack};font-size:16px;line-height:24px;font-weight:600;color:${buttonInk};text-decoration:none;border-radius:${buttonRadius};">${label}</a>
</td>
</tr>
</table>
<p style="margin:0 0 8px 0;${textBody}">${expiry}</p>
<#-- Güvenlik notu düğmenin hemen altındadır. Uzun adres en sonda ve sessiz renkte durur. -->
<#if note?has_content>
<p style="margin:0 0 24px 0;${textBody}">${note}</p>
</#if>
<p style="margin:0 0 4px 0;${textQuiet}">${msg("atCopyHint")}</p>
<#-- Açık istisna: bu satır yalnız adres taşır. Adres sözcük değildir ve tablo hücresinde başka yolla 320 piksele sığmaz. -->
<p style="margin:0;${textQuiet}word-break:break-all;"><a href="${link}" style="color:${quiet};text-decoration:none;">${link}</a></p>
</#macro>

<#-- Bilgi e-postası: başlık, açıklama (iç içerik) ve güvenlik notu. Düğme yoktur. -->
<#macro noticeEmail title note="">
<@frame title=title>
<@heading text=title />
<#nested>
<#if note?has_content>
<p style="margin:8px 0 0 0;${textBody}">${note}</p>
</#if>
</@frame>
</#macro>

<#-- Güvenlik bildiriminin zamanı ve isteğin geldiği ağ adresi. Bütün bildirimler aynı biçimi kullanır. -->
<#macro eventFacts event>
<p style="margin:0 0 4px 0;${textQuiet}">${msg("atWhen", event.date)}</p>
<#if event.ipAddress?has_content>
<p style="margin:0 0 16px 0;${textQuiet}">${msg("atIp", event.ipAddress)}</p>
</#if>
</#macro>

<#-- Seçim stilini desteklemeyen posta uygulamalarında da kod tek parça metindir. -->
<#macro codeEmail title code note>
<@frame title=title>
<@heading text=title />
<#nested>
<p style="margin:8px 0;padding:16px 8px;background-color:${pageBg};border-radius:${buttonRadius};text-align:center;${textCode}"><span dir="ltr" style="-webkit-user-select:all;user-select:all;">${code}</span></p>
<@paragraph>${msg("atCodeCopyHint")}</@paragraph>
<p style="margin:0;${textBody}">${note}</p>
</@frame>
</#macro>

<#-- İşlem e-postası: başlık, açıklama (iç içerik), düğme, süre ve güvenlik notu. -->
<#macro actionEmail title link label expiry note>
<@frame title=title>
<@heading text=title />
<#nested>
<@action link=link label=label expiry=expiry note=note />
</@frame>
</#macro>
