using System;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Idpass.Net;

/// <summary>idpass girişinin ayarları. Gizli değerleri yapılandırmadan okuyun.</summary>
public sealed class IdpassLoginOptions
{
    /// <summary>Keycloak bölgesinin https adresi. Örnek: https://id.ornek.com/realms/demo</summary>
    public required string Authority { get; init; }

    /// <summary>Keycloak istemci kimliği.</summary>
    public required string ClientId { get; init; }

    /// <summary>Gizli istemci için parola. Açık istemcide boş kalır.</summary>
    public string? ClientSecret { get; init; }

    /// <summary>Keycloak'ta kayıtlı dönüş yolu.</summary>
    public string CallbackPath { get; init; } = "/signin-oidc";

    /// <summary>Hazır sağlayıcı bilgisi. Boşsa bilgi idpass adresinden alınır.</summary>
    public OpenIdConnectConfiguration? Configuration { get; init; }

    /// <summary>Sağlayıcıyla konuşan HTTP katmanı. Boşsa varsayılan katman kullanılır.</summary>
    public HttpMessageHandler? Backchannel { get; init; }
}

/// <summary>.NET uygulamasında idpass ile tek giriş.</summary>
public static class IdpassLogin
{
    public const string CookieScheme = "idpass.cookie";
    public const string ProviderScheme = "idpass";
    public const string SessionCookie = "__Host-idpass";

    /// <summary>Kod akışını, S256 korumasını ve sunucu çerezini kurar.</summary>
    public static AuthenticationBuilder AddIdpassLogin(this IServiceCollection services, IdpassLoginOptions settings)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentException.ThrowIfNullOrWhiteSpace(settings.ClientId);
        if (!Uri.TryCreate(settings.Authority, UriKind.Absolute, out var address) || address.Scheme != Uri.UriSchemeHttps
            || address.UserInfo.Length != 0 || address.Query.Length != 0 || address.Fragment.Length != 0)
        {
            throw new ArgumentException("idpass adresi https ile başlamalı.", nameof(settings));
        }

        var issuer = settings.Authority.TrimEnd('/');

        return services
            .AddAuthentication(options =>
            {
                options.DefaultScheme = CookieScheme;
                options.DefaultChallengeScheme = ProviderScheme;
            })
            .AddCookie(CookieScheme, options =>
            {
                options.Cookie.Name = SessionCookie;
                options.Cookie.Path = "/";
                options.Cookie.HttpOnly = true;
                options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.ExpireTimeSpan = TimeSpan.FromHours(8);
                options.SlidingExpiration = false;
            })
            .AddOpenIdConnect(ProviderScheme, options =>
            {
                options.SignInScheme = CookieScheme;
                options.Authority = issuer;
                options.ClientId = settings.ClientId;
                options.ClientSecret = settings.ClientSecret;
                options.CallbackPath = settings.CallbackPath;
                options.ResponseType = OpenIdConnectResponseType.Code;
                options.ResponseMode = OpenIdConnectResponseMode.FormPost;
                options.UsePkce = true;
                options.SaveTokens = false;
                options.GetClaimsFromUserInfoEndpoint = false;
                options.MapInboundClaims = false;
                options.RequireHttpsMetadata = true;

                options.CorrelationCookie.HttpOnly = true;
                options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
                options.NonceCookie.HttpOnly = true;
                options.NonceCookie.SecurePolicy = CookieSecurePolicy.Always;

                options.ProtocolValidator.RequireNonce = true;
                // ASP.NET Core, korumalı state verisini bu olaydan önce açar.
                // Ardından işlemi başlatan tarayıcının çerezini doğrular.
                // Protokol doğrulayıcısına ikinci bir state değeri aktarılmaz.
                options.Events.OnMessageReceived = async context =>
                {
                    var request = context.Request;
                    if (context.Properties is null || !HttpMethods.IsPost(request.Method) || !request.HasFormContentType)
                    {
                        context.Fail("Giriş işlemi doğrulanamadı.");
                        return;
                    }

                    var form = await request.ReadFormAsync(request.HttpContext.RequestAborted);
                    if (form["state"].Count != 1 || string.IsNullOrWhiteSpace(form["state"])
                        || form["code"].Count != 1 || string.IsNullOrWhiteSpace(form["code"])
                        || form.ContainsKey("error") || form.ContainsKey("id_token") || form.ContainsKey("access_token")
                        || (form.ContainsKey("iss") && (form["iss"].Count != 1 || form["iss"] != issuer)))
                    {
                        context.Fail("Giriş yanıtı doğrulanamadı.");
                    }
                };

                var rules = options.TokenValidationParameters;
                rules.ValidIssuer = issuer;
                rules.ValidAudience = settings.ClientId;
                rules.ValidateIssuer = true;
                rules.ValidateAudience = true;
                rules.IgnoreTrailingSlashWhenValidatingAudience = false;
                rules.ValidateLifetime = true;
                rules.RequireExpirationTime = true;
                rules.RequireSignedTokens = true;
                rules.ValidateIssuerSigningKey = true;
                rules.ClockSkew = TimeSpan.Zero;
                rules.ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 };
                rules.NameClaimType = "preferred_username";
                rules.RoleClaimType = "roles";

                options.Events.OnTokenValidated = context =>
                {
                    var token = context.SecurityToken;
                    var hasParty = token.Payload.TryGetValue("azp", out var party);
                    if (token.Issuer != issuer || string.IsNullOrWhiteSpace(token.Subject)
                        || (hasParty && !settings.ClientId.Equals(party))
                        || (!hasParty && token.Audiences.Skip(1).Any()))
                    {
                        context.Fail("Kimlik doğrulanamadı.");
                    }
                    return Task.CompletedTask;
                };

                if (settings.Configuration is not null)
                {
                    options.Configuration = settings.Configuration;
                }

                options.BackchannelHttpHandler = settings.Backchannel
                    ?? new HttpClientHandler { AllowAutoRedirect = false };

                // Doğrulama başarısızsa yerel oturum açılmaz. Hata ayrıntısı dışarı verilmez.
                options.Events.OnRemoteFailure = context =>
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    context.HandleResponse();
                    return Task.CompletedTask;
                };
            });
    }

    /// <summary>Giriş adresini açar. Giriş bitince kişi yerel yola döner.</summary>
    public static RouteHandlerBuilder MapIdpassLogin(this IEndpointRouteBuilder endpoints, string pattern = "/login", string returnPath = "/")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        if (!returnPath.StartsWith('/') || returnPath.StartsWith("//", StringComparison.Ordinal) || returnPath.StartsWith("/\\", StringComparison.Ordinal))
        {
            throw new ArgumentException("Dönüş yolu bu uygulamanın içinde olmalı.", nameof(returnPath));
        }

        return endpoints.MapGet(pattern, () => Results.Challenge(
            new AuthenticationProperties { RedirectUri = returnPath },
            new[] { ProviderScheme }));
    }
}
