<?php

declare(strict_types=1);

// ID-P307: the installed idpass/laravel package inside a fresh laravel/laravel project,
// signing in against a real Keycloak. Runs inside a throwaway container. Every account and
// password is generated for this run only.

require __DIR__.'/vendor/autoload.php';

use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use Idpass\Laravel\Login;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Auth\GenericUser;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

const APP = 'https://app.idpass.test';

function env_value(string $name): string
{
    $value = getenv($name);
    if (!is_string($value) || $value === '') {
        throw new RuntimeException("missing $name");
    }

    return $value;
}

/** Local profiles are found by Keycloak subject, never by email or name. */
final class Profiles implements UserProvider
{
    public function retrieveById($identifier): ?Authenticatable
    {
        $profiles = json_decode(env_value('IDPASS_P307_PROFILES'), true, flags: JSON_THROW_ON_ERROR);

        return is_string($identifier) && isset($profiles[$identifier])
            ? new GenericUser(['id' => $identifier, 'name' => $profiles[$identifier], 'remember_token' => null])
            : null;
    }

    public function retrieveByToken($identifier, $token): ?Authenticatable { return null; }
    public function updateRememberToken(Authenticatable $user, $token): void {}
    public function retrieveByCredentials(array $credentials): ?Authenticatable { return null; }
    public function validateCredentials(Authenticatable $user, array $credentials): bool { return false; }
    public function rehashPasswordIfRequired(Authenticatable $user, array $credentials, bool $force = false): void {}
}

/** What an application developer adds to the fresh project to wire the SDK in. */
final class IdpassTrialProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(Login::class, static function (): Login {
            $issuer = env_value('IDPASS_P307_ISSUER');

            return new Login(
                $issuer,
                env_value('IDPASS_P307_CLIENT'),
                APP.'/login/return',
                env_value('IDPASS_P307_PUBLIC_KEY'),
                static fn (string $from, string $subject): ?Authenticatable => $from === $issuer
                    ? (new Profiles())->retrieveById($subject)
                    : null,
            );
        });
    }

    public function boot(): void
    {
        Auth::provider('idpass-profiles', static fn () => new Profiles());
        config(['auth.providers.users' => ['driver' => 'idpass-profiles']]);

        Route::middleware('web')->group(static function (): void {
            Route::get('/login', static fn (Request $request) => app(Login::class)->redirect($request))->name('login');
            Route::get('/login/return', static function (Request $request) {
                try {
                    app(Login::class)->authenticate($request, Auth::guard('web'));
                } catch (AuthenticationException) {
                    return response('guest', 401);
                }

                return redirect('/profile');
            });
            Route::get('/logout', static function (Request $request) {
                Auth::guard('web')->logout();
                $request->session()->invalidate();
                $request->session()->regenerateToken();

                return redirect('/profile');
            });
            Route::get('/profile', static fn () => response()->json([
                'profile' => Auth::user()->name, 'laravel' => Application::VERSION,
            ]))->middleware('auth');
        });
    }
}

/** One request through a freshly booted project, like one PHP-FPM worker run. */
function call(array &$cookies, string $url): array
{
    /** @var Application $app */
    $app = require __DIR__.'/bootstrap/app.php';
    $app->register(IdpassTrialProvider::class);
    $kernel = $app->make(Kernel::class);
    $request = Request::create($url, 'GET', [], $cookies);
    $response = $kernel->handle($request);
    foreach ($response->headers->getCookies() as $cookie) {
        if ($cookie->isCleared()) {
            unset($cookies[$cookie->getName()]);
        } else {
            $cookies[$cookie->getName()] = $cookie->getValue();
        }
    }
    $kernel->terminate($request, $response);

    return [$response->getStatusCode(), $response->headers->get('Location'), (string) $response->getContent()];
}

// Waits for the realm, then pins its active signing key the way an operator would.
function realmKey(Client $http, string $issuer): string
{
    $deadline = time() + 240;
    while (true) {
        try {
            $realm = json_decode((string) $http->get($issuer)->getBody(), true, flags: JSON_THROW_ON_ERROR);
            if (is_string($realm['public_key'] ?? null)) {
                return "-----BEGIN PUBLIC KEY-----\n".chunk_split($realm['public_key'], 64, "\n")."-----END PUBLIC KEY-----\n";
            }
        } catch (Throwable $e) {
            if (time() > $deadline) {
                throw new RuntimeException('Keycloak did not start: '.$e->getMessage());
            }
        }
        sleep(2);
    }
}

/** Plays the person at the real Keycloak pages. $consent is the button pressed on the consent page. */
function signIn(string $authorizeUrl, string $username, string $password, string $consent): string
{
    $browser = new Client(['cookies' => new CookieJar(), 'allow_redirects' => false, 'http_errors' => false, 'timeout' => 20]);
    $response = $browser->get($authorizeUrl);
    for ($step = 0; $step < 8; ++$step) {
        if ($response->getStatusCode() === 302) {
            $location = $response->getHeaderLine('Location');
            // Keycloak moves between its own pages, for example to the consent page.
            if (!str_starts_with($location, env_value('IDPASS_P307_ISSUER').'/login-actions/')) {
                return $location;
            }
            $response = $browser->get($location);
            continue;
        }
        $html = (string) $response->getBody();
        if (!preg_match('~<form[^>]+action="([^"]*login-actions/(authenticate|consent|required-action)[^"]*)"~', $html, $form)) {
            return 'page:'.$response->getStatusCode();
        }
        $fields = [];
        if ($form[2] !== 'authenticate') {
            preg_match_all('~<input[^>]+type="hidden"[^>]+name="([^"]+)"[^>]+value="([^"]*)"~', $html, $hidden, PREG_SET_ORDER);
            foreach ($hidden as [, $name, $value]) {
                $fields[$name] = html_entity_decode($value);
            }
            $fields[$consent] = $consent === 'accept' ? 'Yes' : 'No';
        } else {
            if (str_contains($html, 'name="username"')) {
                $fields['username'] = $username;
            }
            if (str_contains($html, 'name="password"')) {
                $fields['password'] = $password;
            }
            if (str_contains($html, 'name="credentialId"')) {
                $fields['credentialId'] = '';
            }
        }
        if (!$fields) {
            return 'page:form';
        }
        $action = html_entity_decode($form[1]);
        if (str_starts_with($action, '/')) {
            // The consent page posts to a path on the same Keycloak origin.
            $action = preg_replace('~^(https://[^/]+).*$~', '$1', env_value('IDPASS_P307_ISSUER')).$action;
        }
        $response = $browser->post($action, ['form_params' => $fields]);
    }

    return 'page:loop';
}

/** One person, one Laravel session: start login, sign in at Keycloak, come back. */
function journey(string $username, string $password, string $consent = 'accept'): array
{
    $cookies = [];
    [$before, $beforeTarget] = call($cookies, APP.'/profile');
    [$code, $authorize] = call($cookies, APP.'/login');
    if ($code !== 302 || !str_starts_with((string) $authorize, env_value('IDPASS_P307_ISSUER').'/protocol/openid-connect/auth?')) {
        throw new RuntimeException("login did not go to Keycloak: $code");
    }
    $back = signIn($authorize, $username, $password, $consent);
    $result = ['before' => $before, 'beforeTarget' => $beforeTarget];
    $result['keycloak'] = str_starts_with($back, APP.'/login/return?') ? 'returned' : $back;
    if ($result['keycloak'] !== 'returned') {
        return [$cookies, $result];
    }
    parse_str((string) parse_url($back, PHP_URL_QUERY), $query);
    $result['returnError'] = $query['error'] ?? null;
    [$result['callback'], $result['callbackTarget']] = call($cookies, $back);
    [$result['profileStatus'], $result['profileTarget'], $body] = call($cookies, APP.'/profile');
    $json = json_decode($body, true);
    $result['profile'] = $json['profile'] ?? null;
    $result['laravel'] = $json['laravel'] ?? null;
    $result['returnUrl'] = $back;

    return [$cookies, $result];
}

$issuer = env_value('IDPASS_P307_ISSUER');
putenv('IDPASS_P307_PUBLIC_KEY='.realmKey(new Client(['timeout' => 10]), $issuer));
$report = ['php' => PHP_VERSION];

// ID-P307-A: each authorized person lands on their own protected profile.
[$alice, $report['alice']] = journey('alice', env_value('IDPASS_P307_ALICE'));
[, $report['bob']] = journey('bob', env_value('IDPASS_P307_BOB'));

// ID-P307-B: the person cancels on the Keycloak consent page and stays a guest.
[, $report['cancel']] = journey('dave', env_value('IDPASS_P307_DAVE'), 'cancel');
// Keycloak knows carol, but this app has no profile for her.
[, $report['carol']] = journey('carol', env_value('IDPASS_P307_CAROL'));
// A wrong password never reaches the app.
[, $report['wrongPassword']] = journey('alice', 'not-'.env_value('IDPASS_P307_ALICE'));

// ID-P307-B: after logout the protected route is closed, also for the old cookie and the old return link.
$old = $alice;
[$report['logout'], $report['logoutTarget']] = call($alice, APP.'/logout');
[$report['afterLogout'], $report['afterLogoutTarget']] = call($alice, APP.'/profile');
$report['oldCookieRestored'] = count($old) > 0;
[$report['oldCookie'], $report['oldCookieTarget']] = call($old, APP.'/profile');
[$report['replayReturn']] = call($alice, $report['alice']['returnUrl'] ?? APP.'/login/return');
[$report['afterReplay']] = call($alice, APP.'/profile');

foreach (['alice', 'bob', 'carol', 'cancel'] as $name) {
    unset($report[$name]['returnUrl']);
}
$report['laravel'] = $report['alice']['laravel'] ?? null;
echo 'ID-P307 '.json_encode($report, JSON_UNESCAPED_SLASHES)."\n";
