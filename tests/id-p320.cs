// ID-P320: a fresh `dotnet new web` project with sdk/net/login.cs added, signing in against a real
// Keycloak through the ASP.NET Core cookie session. Runs inside a throwaway container.
// Every account and password is generated for this run only.
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Idpass.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

static string Env(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
    ? value
    : throw new InvalidOperationException("missing " + name);

const string Site = "http://127.0.0.1:5320";
var issuer = Env("IDPASS_P320_ISSUER");

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(Site);
builder.Logging.ClearProviders();
builder.Services.AddControllers();
// This is the whole SDK wiring an application developer writes.
builder.Services.AddIdpassLogin(new IdpassLoginOptions { Authority = issuer, ClientId = Env("IDPASS_P320_CLIENT") });
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
await app.StartAsync();

// Where the person was left at Keycloak, kept as evidence. Never holds a code or a password.
var lastPage = "";
var report = new Dictionary<string, object?> { ["dotnet"] = Environment.Version.ToString() };
await WaitForKeycloak(issuer);

// ID-P320-A: each person reaches the protected controller and the controller sees that person.
var alice = await Journey("alice", Env("IDPASS_P320_ALICE"));
report["alice"] = alice.Result;
report["bob"] = (await Journey("bob", Env("IDPASS_P320_BOB"))).Result;

// ID-P320-B: carol signs in to another application of the same realm, with the same return address.
// Her code for that application is put into this app's own return form. This app must not accept it.
var otherClient = Env("IDPASS_P320_OTHER_CLIENT");
report["otherApp"] = (await Journey("carol", Env("IDPASS_P320_CAROL"), async () =>
{
    var verifier = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    var challenge = Microsoft.IdentityModel.Tokens.Base64UrlEncoder.Encode(
        System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)));
    var form = await SignIn(issuer + "/protocol/openid-connect/auth?client_id=" + otherClient
        + "&redirect_uri=" + Uri.EscapeDataString(Site + "/signin-oidc") + "&response_type=code&response_mode=form_post"
        + "&scope=openid&state=other&nonce=other&code_challenge=" + challenge + "&code_challenge_method=S256",
        "carol", Env("IDPASS_P320_CAROL"));
    return form?.FirstOrDefault(p => p.Key == "code").Value;
})).Result;
// The app's own sign-in request cannot be reused by the other application either.
var swap = await AppGet(new Dictionary<string, string>(), "/profile");
var swapped = Regex.Replace(swap.Headers.Location!.AbsoluteUri, "([?&]client_id=)[^&]*", "${1}" + otherClient);
using (var browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }))
{
    report["requestSwap"] = (int)(await browser.GetAsync(swapped)).StatusCode;
}
// A wrong password never comes back to the app.
report["wrongPassword"] = (await Journey("alice", "not-" + Env("IDPASS_P320_ALICE"))).Result;
// Alice's own code is single use. Replaying her return form does not open a new session.
var replay = await Callback(new Dictionary<string, string>(), alice.ReturnForm);
report["replay"] = new { status = (int)replay.StatusCode, session = SessionOf(replay) };

Console.WriteLine("ID-P320 " + JsonSerializer.Serialize(report));
await app.StopAsync();

// One person in one browser: open the protected page, sign in at Keycloak, come back.
// foreignCode, when given, replaces the code in the return form with a code issued to another application.
async Task<(Dictionary<string, object?> Result, List<KeyValuePair<string, string>> ReturnForm)> Journey(
    string username, string password, Func<Task<string?>>? foreignCode = null)
{
    var cookies = new Dictionary<string, string>();
    var result = new Dictionary<string, object?>();
    var guest = await AppGet(cookies, "/profile");
    result["guest"] = (int)guest.StatusCode;
    var authorize = guest.Headers.Location?.AbsoluteUri ?? "";
    result["challenge"] = authorize.StartsWith(issuer + "/protocol/openid-connect/auth?", StringComparison.Ordinal);
    var form = await SignIn(authorize, username, password);
    result["keycloak"] = form is null ? "stayed" : "returned";
    result["keycloakPage"] = lastPage;
    if (form is null)
    {
        return (result, new());
    }
    if (foreignCode is not null)
    {
        var code = await foreignCode();
        result["foreignCode"] = code is not null;
        form = form.Select(p => p.Key == "code" ? new KeyValuePair<string, string>("code", code ?? "") : p).ToList();
    }
    result["returnError"] = form.FirstOrDefault(p => p.Key == "error").Value;
    var back = await Callback(cookies, form);
    result["callback"] = (int)back.StatusCode;
    result["callbackTarget"] = back.Headers.Location?.OriginalString;
    result["session"] = SessionOf(back);
    var profile = await AppGet(cookies, "/profile");
    result["profileStatus"] = (int)profile.StatusCode;
    result["profileTarget"] = profile.Headers.Location?.AbsoluteUri.Split('?')[0];
    if (profile.StatusCode == HttpStatusCode.OK)
    {
        using var json = JsonDocument.Parse(await profile.Content.ReadAsStringAsync());
        result["name"] = json.RootElement.GetProperty("name").GetString();
        result["subject"] = json.RootElement.GetProperty("subject").GetString();
    }
    return (result, form);
}

// Cookies are kept by hand: the app runs on plain loopback http, the SDK marks them Secure.
async Task<HttpResponseMessage> AppGet(Dictionary<string, string> cookies, string path)
{
    using var request = new HttpRequestMessage(HttpMethod.Get, Site + path);
    return await SendToApp(cookies, request);
}

async Task<HttpResponseMessage> Callback(Dictionary<string, string> cookies, List<KeyValuePair<string, string>> form)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, Site + "/signin-oidc") { Content = new FormUrlEncodedContent(form) };
    return await SendToApp(cookies, request);
}

async Task<HttpResponseMessage> SendToApp(Dictionary<string, string> cookies, HttpRequestMessage request)
{
    using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
    if (cookies.Count > 0)
    {
        request.Headers.Add("Cookie", string.Join("; ", cookies.Select(c => c.Key + "=" + c.Value)));
    }
    var response = await client.SendAsync(request);
    foreach (var line in response.Headers.TryGetValues("Set-Cookie", out var lines) ? lines : [])
    {
        var pair = line.Split(';')[0];
        var at = pair.IndexOf('=');
        var (name, value) = (pair[..at], pair[(at + 1)..]);
        if (value.Length == 0 || line.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase))
        {
            cookies.Remove(name);
        }
        else
        {
            cookies[name] = value;
        }
    }
    await response.Content.LoadIntoBufferAsync();
    return response;
}

static bool SessionOf(HttpResponseMessage response) => response.Headers.TryGetValues("Set-Cookie", out var lines)
    && lines.Any(l => l.StartsWith(IdpassLogin.SessionCookie + "=", StringComparison.Ordinal) && !l.StartsWith(IdpassLogin.SessionCookie + "=;", StringComparison.Ordinal));

// Plays the person at the real Keycloak pages. Returns the form_post fields Keycloak sends back to the app.
async Task<List<KeyValuePair<string, string>>?> SignIn(string authorizeUrl, string username, string password)
{
    using var browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, CookieContainer = new CookieContainer() })
        { Timeout = TimeSpan.FromSeconds(20) };
    var response = await browser.GetAsync(authorizeUrl);
    lastPage = "";
    for (var step = 0; step < 8; step++)
    {
        if (response.StatusCode == HttpStatusCode.Found)
        {
            var location = response.Headers.Location!.AbsoluteUri;
            if (!location.StartsWith(issuer + "/", StringComparison.Ordinal))
            {
                return null;
            }
            response = await browser.GetAsync(location);
            continue;
        }
        var html = await response.Content.ReadAsStringAsync();
        lastPage = (int)response.StatusCode + " " + Regex.Match(html, "<title>([^<]*)</title>").Groups[1].Value.Trim()
            + " " + Regex.Match(html, "(?:kc-feedback-text|input-error)[^>]*>\\s*([^<]{1,120})").Groups[1].Value.Trim();
        var action = Regex.Match(html, "<form[^>]+action=\"([^\"]+)\"", RegexOptions.IgnoreCase);
        if (!action.Success)
        {
            return null;
        }
        var target = WebUtility.HtmlDecode(action.Groups[1].Value);
        if (target.StartsWith(Site + "/signin-oidc", StringComparison.Ordinal))
        {
            // Keycloak's form_post page: the fields a real browser would post to the app.
            // Keycloak writes this page in upper case tags.
            const RegexOptions Any = RegexOptions.IgnoreCase;
            return Regex.Matches(html, "<input[^>]*>", Any).Select(m => m.Value)
                .Where(tag => Regex.IsMatch(tag, "type=\"hidden\"", Any))
                .Select(tag => new KeyValuePair<string, string>(
                    WebUtility.HtmlDecode(Regex.Match(tag, "name=\"([^\"]*)\"", Any).Groups[1].Value),
                    WebUtility.HtmlDecode(Regex.Match(tag, "value=\"([^\"]*)\"", Any).Groups[1].Value)))
                .ToList();
        }
        if (!target.Contains("/login-actions/authenticate", StringComparison.Ordinal) || !html.Contains("name=\"password\""))
        {
            return null;
        }
        var fields = new Dictionary<string, string> { ["password"] = password };
        if (html.Contains("name=\"username\""))
        {
            fields["username"] = username;
        }
        if (html.Contains("name=\"credentialId\""))
        {
            fields["credentialId"] = "";
        }
        response = await browser.PostAsync(target, new FormUrlEncodedContent(fields));
        if (response.StatusCode == HttpStatusCode.OK && (await response.Content.ReadAsStringAsync()).Contains("name=\"password\""))
        {
            // Keycloak showed the login page again, so the password was refused.
            return null;
        }
    }
    return null;
}

static async Task WaitForKeycloak(string issuer)
{
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
    var deadline = DateTime.UtcNow.AddMinutes(4);
    while (true)
    {
        try
        {
            if ((await http.GetAsync(issuer + "/.well-known/openid-configuration")).IsSuccessStatusCode)
            {
                return;
            }
        }
        catch (Exception) when (DateTime.UtcNow < deadline)
        {
        }
        if (DateTime.UtcNow > deadline)
        {
            throw new InvalidOperationException("Keycloak did not start");
        }
        await Task.Delay(2000);
    }
}

/// <summary>The protected controller of the trial app.</summary>
[ApiController]
[Authorize]
[Route("profile")]
public sealed class ProfileController : ControllerBase
{
    [HttpGet]
    public IActionResult Get() => Ok(new
    {
        name = User.Identity?.Name,
        subject = User.FindFirst("sub")?.Value,
    });
}
