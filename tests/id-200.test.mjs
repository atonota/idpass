import assert from 'node:assert/strict'
import {spawn, spawnSync} from 'node:child_process'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {createServer} from 'node:net'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, before, test} from 'node:test'
import {fileURLToPath} from 'node:url'

// Gerçek ASP.NET Core OpenIdConnect işleyicisi derlenir ve Kestrel üzerinde çalışır.
// Keycloak yerine testte yerel bir demo sağlayıcı kullanılır. Canlı Keycloak akışı bu testte doğrulanmaz.
const source = fileURLToPath(new URL('../sdk/net/login.cs', import.meta.url))
const env = {...process.env, DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_NOLOGO: '1'}

const program = String.raw`using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Idpass.Net;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

var site = "http://127.0.0.1:" + args[0];
const string authority = "https://idpass.test/realms/demo";
const string clientId = "dotnet-demo";

var defaults = new ServiceCollection();
defaults.AddLogging();
defaults.AddDataProtection().UseEphemeralDataProtectionProvider();
defaults.AddIdpassLogin(new IdpassLoginOptions { Authority = authority, ClientId = clientId });
using (var services = defaults.BuildServiceProvider())
{
    var options = services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(IdpassLogin.ProviderScheme);
    if (options.BackchannelHttpHandler is not HttpClientHandler { AllowAutoRedirect: false })
        throw new InvalidOperationException("Kimlik sunucusu yönlendirmeleri kapalı olmalı.");
}

using var rsa = RSA.Create(2048);
using var wrongKey = RSA.Create(2048);
var config = new OpenIdConnectConfiguration
{
    Issuer = authority,
    AuthorizationEndpoint = site + "/__idp/authorize",
    TokenEndpoint = authority + "/protocol/openid-connect/token",
};
config.SigningKeys.Add(new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = "demo-key" });
var idp = new DemoIdp(authority, clientId, site + "/signin-oidc",
    new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = "demo-key" }, SecurityAlgorithms.RsaSha256),
    new SigningCredentials(new RsaSecurityKey(wrongKey) { KeyId = "demo-key" }, SecurityAlgorithms.RsaSha256));

var builder = WebApplication.CreateBuilder();
builder.WebHost.UseUrls(site);
builder.Logging.ClearProviders();
builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
builder.Services.AddIdpassLogin(new IdpassLoginOptions
{
    Authority = authority,
    ClientId = clientId,
    Configuration = config,
    Backchannel = idp,
});

var app = builder.Build();
app.UseAuthentication();
app.MapIdpassLogin("/login", "/me");
app.MapGet("/me", (HttpContext context) => context.User.Identity?.IsAuthenticated == true
    ? Results.Text(context.User.Identity.Name ?? "")
    : Results.StatusCode(StatusCodes.Status401Unauthorized));
app.MapGet("/__idp/authorize", (HttpRequest request) => idp.Authorize(request.Query));
app.MapGet("/__idp/token-calls", () => Results.Text(idp.TokenCalls.ToString()));

await app.StartAsync();
Console.WriteLine("READY");
await app.WaitForShutdownAsync();

// Demo sağlayıcı: demo hesabı için kod verir, kodu imzalı kimlik belgesiyle değiştirir.
sealed class DemoIdp(string issuer, string clientId, string redirectUri, SigningCredentials credentials, SigningCredentials foreign) : HttpMessageHandler
{
    private readonly ConcurrentDictionary<string, (string Nonce, string Challenge, string Fault)> codes = new();
    private int tokenCalls;

    public int TokenCalls => Volatile.Read(ref tokenCalls);

    public IResult Authorize(IQueryCollection query)
    {
        if (query["client_id"] != clientId || query["redirect_uri"] != redirectUri
            || query["response_type"] != "code" || query["code_challenge_method"] != "S256")
        {
            return Results.BadRequest();
        }

        var code = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        codes[code] = (query["nonce"].ToString(), query["code_challenge"].ToString(), query["fault"].ToString());
        return Results.Json(new { code });
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref tokenCalls);
        var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken));
        string Field(string name) => form.TryGetValue(name, out var value) ? value.ToString() : "";

        if (request.RequestUri?.AbsoluteUri != issuer + "/protocol/openid-connect/token"
            || Field("grant_type") != "authorization_code"
            || Field("client_id") != clientId
            || Field("redirect_uri") != redirectUri
            || !codes.TryRemove(Field("code"), out var grant)
            || Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(Field("code_verifier")))) != grant.Challenge)
        {
            return new HttpResponseMessage(HttpStatusCode.BadRequest)
            {
                Content = new StringContent("{\"error\":\"invalid_grant\"}", Encoding.UTF8, "application/json"),
            };
        }

        var accessToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var accessHash = SHA256.HashData(Encoding.ASCII.GetBytes(accessToken));
        var now = grant.Fault == "expired" ? DateTime.UtcNow.AddMinutes(-6) : DateTime.UtcNow;
        var claims = new Dictionary<string, object>
        {
            ["sub"] = grant.Fault == "subject" ? "" : "demo-id",
            ["aud"] = grant.Fault switch
            {
                "audience" => "other",
                "audience-slash" => clientId + "/",
                "multi-no-party" or "multi-wrong-party" or "multi-valid" => new[] { clientId, "other" },
                _ => clientId,
            },
            ["preferred_username"] = "demo",
            ["nonce"] = grant.Fault == "nonce" ? "wrong" : grant.Nonce,
            ["at_hash"] = Base64UrlEncoder.Encode(accessHash[..16]),
        };
        if (grant.Fault != "multi-no-party")
        {
            claims["azp"] = grant.Fault is "party" or "multi-wrong-party" ? "other" : clientId;
        }
        var idToken = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = grant.Fault == "issuer" ? "https://foreign.test" : issuer,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(5),
            SigningCredentials = grant.Fault == "signature" ? foreign : credentials,
            Claims = claims,
        });

        var body = JsonSerializer.Serialize(new { access_token = accessToken, token_type = "Bearer", expires_in = 300, id_token = idToken });
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
    }
}
`

let work
let server
let site

const freePort = () => new Promise((resolve, reject) => {
  const probe = createServer()
  probe.once('error', reject)
  probe.listen(0, '127.0.0.1', () => {
    const {port} = probe.address()
    probe.close(() => resolve(port))
  })
})

const dotnetMajor = () => {
  const result = spawnSync('dotnet', ['--version'], {cwd: work, env, encoding: 'utf8'})
  assert.equal(result.status, 0, `dotnet bulunamadı: ${result.error?.message ?? result.stderr}`)
  const major = Number.parseInt(result.stdout.trim().split('.')[0], 10)
  assert.ok(major >= 8, `.NET 8 veya üstü gerekli. Bulunan: ${result.stdout.trim()}`)
  return major
}

const waitReady = child => new Promise((resolve, reject) => {
  let output = ''
  const timer = setTimeout(() => reject(new Error(`Sunucu açılmadı:\n${output}`)), 60_000)
  child.stdout.on('data', chunk => {
    output += chunk
    if (output.includes('READY')) {
      clearTimeout(timer)
      resolve()
    }
  })
  child.stderr.on('data', chunk => { output += chunk })
  child.once('exit', code => {
    clearTimeout(timer)
    reject(new Error(`Sunucu kapandı (${code}):\n${output}`))
  })
})

before(async () => {
  work = await mkdtemp(join(tmpdir(), 'idpass-200-'))
  const major = dotnetMajor()
  await writeFile(join(work, 'Idpass200.csproj'), `<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net${major}.0</TargetFramework>
    <OutputType>Exe</OutputType>
    <AssemblyName>Idpass200</AssemblyName>
    <Nullable>enable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="${source}" />
    <PackageReference Include="Microsoft.AspNetCore.Authentication.OpenIdConnect" Version="${major}.0.*" />
  </ItemGroup>
</Project>
`)
  await writeFile(join(work, 'Program.cs'), program)

  const out = join(work, 'out')
  const build = spawnSync('dotnet', ['build', '-c', 'Release', '-o', out], {cwd: work, env, encoding: 'utf8', timeout: 600_000})
  assert.equal(build.status, 0, `.NET derlemesi başarısız:\n${build.stdout}\n${build.stderr}`)

  const port = await freePort()
  site = `http://127.0.0.1:${port}`
  server = spawn('dotnet', [join(out, 'Idpass200.dll'), String(port)], {cwd: work, env, stdio: ['ignore', 'pipe', 'pipe']})
  await waitReady(server)
}, {timeout: 700_000})

after(async () => {
  server?.kill()
  if (work) await rm(work, {recursive: true, force: true})
})

const cookiesOf = response => new Map(response.headers.getSetCookie().map(line => {
  const pair = line.split(';')[0]
  const at = pair.indexOf('=')
  return [pair.slice(0, at), pair.slice(at + 1)]
}))

const cookieHeader = (...jars) => jars.flatMap(jar => [...jar]).filter(([, value]) => value).map(([name, value]) => `${name}=${value}`).join('; ')

const sessionLine = response => response.headers.getSetCookie().find(line => /^__Host-idpass=[^;]+/.test(line))

const tokenCalls = async () => Number(await (await fetch(`${site}/__idp/token-calls`)).text())

const startLogin = async () => {
  const response = await fetch(`${site}/login`, {redirect: 'manual'})
  assert.equal(response.status, 302)
  return {url: new URL(response.headers.get('location')), cookies: cookiesOf(response)}
}

const issueCode = async url => {
  const response = await fetch(url)
  assert.equal(response.status, 200)
  return (await response.json()).code
}

const callback = (cookies, code, state, extra = []) => fetch(`${site}/signin-oidc`, {
  method: 'POST',
  redirect: 'manual',
  headers: {cookie: cookieHeader(cookies)},
  body: new URLSearchParams([['code', code], ['state', state], ...extra]),
})

const whoAmI = cookies => fetch(`${site}/me`, {headers: {cookie: cookieHeader(...cookies)}})

test('ID-200-A .NET uygulaması kayıtlı dönüş adresiyle demo hesabını tanır', async () => {
  assert.equal((await whoAmI([])).status, 401)

  const login = await startLogin()
  const query = login.url.searchParams
  assert.equal(`${login.url.origin}${login.url.pathname}`, `${site}/__idp/authorize`)
  assert.equal(query.get('response_type'), 'code')
  assert.equal(query.get('response_mode'), 'form_post')
  assert.equal(query.get('client_id'), 'dotnet-demo')
  assert.equal(query.get('redirect_uri'), `${site}/signin-oidc`)
  assert.equal(query.get('code_challenge_method'), 'S256')
  assert.ok(query.get('code_challenge'))
  assert.ok(query.get('state'))
  assert.ok(query.get('nonce'))

  const calls = await tokenCalls()
  const response = await callback(login.cookies, await issueCode(login.url), query.get('state'))
  assert.equal(response.status, 302)
  assert.equal(response.headers.get('location'), '/me')
  assert.equal(await tokenCalls(), calls + 1)

  const line = sessionLine(response)
  assert.ok(line, 'Sunucu oturum çerezi oluşmadı.')
  assert.match(line, /; httponly/i)
  assert.match(line, /; secure/i)
  assert.match(line, /; samesite=lax/i)

  const me = await whoAmI([cookiesOf(response)])
  assert.equal(me.status, 200)
  assert.equal(await me.text(), 'demo')
})

test('ID-200-B farklı state değeri reddedilir ve yerel oturum açılmaz', async () => {
  const first = await startLogin()
  const second = await startLogin()
  const code = await issueCode(first.url)
  const state = first.url.searchParams.get('state')
  const otherState = second.url.searchParams.get('state')
  const brokenState = state.slice(0, -2) + (state.endsWith('AA') ? 'BB' : 'AA')
  assert.notEqual(otherState, state)

  const calls = await tokenCalls()
  for (const wrong of [otherState, brokenState]) {
    const response = await callback(first.cookies, code, wrong)
    assert.equal(response.status, 403)
    assert.equal(sessionLine(response), undefined)
    assert.equal((await whoAmI([first.cookies, cookiesOf(response)])).status, 401)
  }
  assert.equal(await tokenCalls(), calls, 'Reddedilen yanıt için kod değiştirilmemeli.')

  // Aynı tarayıcı kendi state değeriyle hâlâ giriş yapabilir. Red, kurulum hatasından gelmez.
  const valid = await callback(first.cookies, code, state)
  assert.equal(valid.status, 302)
  assert.ok(sessionLine(valid))
})

test('ID-200 çerezi olmayan veya birden çok değer gönderen istek kodu kullanamaz', async () => {
  const {url, cookies} = await startLogin()
  const code = await issueCode(url)
  const state = url.searchParams.get('state')
  const calls = await tokenCalls()
  for (const [jar, extra] of [
    [new Map(), []],
    [cookies, [['state', state]]],
    [cookies, [['code', 'other']]],
    [cookies, [['iss', 'https://foreign.test']]],
    [cookies, [['id_token', 'other']]],
  ]) {
    const response = await callback(jar, code, state, extra)
    assert.equal(response.status, 403)
    assert.equal(sessionLine(response), undefined)
  }
  assert.equal(await tokenCalls(), calls)
})

test('ID-200 birden fazla hedef varsa doğru istemci adına verilen belge geçerlidir', async () => {
  const {url, cookies} = await startLogin()
  url.searchParams.set('fault', 'multi-valid')
  const response = await callback(cookies, await issueCode(url), url.searchParams.get('state'))
  assert.equal(response.status, 302)
  assert.ok(sessionLine(response))
})

for (const fault of [
  'signature', 'issuer', 'audience', 'audience-slash', 'party', 'multi-no-party',
  'multi-wrong-party', 'nonce', 'expired', 'subject',
]) {
  test(`ID-200 geçersiz kimlik belgesi oturum açmaz (${fault})`, async () => {
    const {url, cookies} = await startLogin()
    url.searchParams.set('fault', fault)
    const calls = await tokenCalls()
    const response = await callback(cookies, await issueCode(url), url.searchParams.get('state'))
    assert.equal(response.status, 403)
    assert.equal(await tokenCalls(), calls + 1)
    assert.equal(sessionLine(response), undefined)
    assert.equal((await whoAmI([cookiesOf(response)])).status, 401)
  })
}
