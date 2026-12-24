<?php

declare(strict_types=1);

// ID-P308: the installed idpass/symfony package behind a real Symfony firewall and a real Keycloak.
// Runs inside a throwaway container. Every account and password is generated for this run only.

require __DIR__.'/vendor/autoload.php';

use GuzzleHttp\Client;
use GuzzleHttp\Cookie\CookieJar;
use Idpass\Symfony\Login;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\BrowserKit\Cookie;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\User\InMemoryUser;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;

const APP = 'https://app.idpass.test';

function env(string $name): string
{
    $value = getenv($name);
    if (!is_string($value) || $value === '') {
        throw new RuntimeException("missing $name");
    }

    return $value;
}

final class Profiles
{
    /** Local profiles are found by Keycloak issuer and subject, never by email or name. */
    public static function login(): Login
    {
        $issuer = env('IDPASS_P308_ISSUER');
        $profiles = json_decode(env('IDPASS_P308_PROFILES'), true, flags: JSON_THROW_ON_ERROR);

        return new Login(
            $issuer,
            env('IDPASS_P308_CLIENT'),
            APP.'/login/return',
            env('IDPASS_P308_PUBLIC_KEY'),
            static fn (string $from, string $subject): ?UserInterface => $from === $issuer && isset($profiles[$subject])
                // Same shape as the firewall's user provider, so the session refresh keeps the user.
                ? new InMemoryUser($profiles[$subject], '', ['ROLE_USER'])
                : null,
        );
    }
}

final class TrialKernel extends Kernel
{
    use MicroKernelTrait;

    public function registerBundles(): iterable
    {
        return [new FrameworkBundle(), new SecurityBundle()];
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir().'/id-p308/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir().'/id-p308/log';
    }

    protected function configureContainer(ContainerConfigurator $c): void
    {
        $c->extension('framework', [
            'secret' => bin2hex(random_bytes(16)),
            'test' => true,
            'http_method_override' => false,
            'handle_all_throwables' => true,
            'php_errors' => ['log' => true],
            'router' => ['utf8' => true],
            'session' => ['storage_factory_id' => 'session.storage.factory.mock_file', 'cookie_secure' => true],
        ]);
        $profiles = json_decode(env('IDPASS_P308_PROFILES'), true, flags: JSON_THROW_ON_ERROR);
        $users = [];
        foreach ($profiles as $name) {
            $users[$name] = ['password' => '', 'roles' => ['ROLE_USER']];
        }
        $c->extension('security', [
            'providers' => ['profiles' => ['memory' => ['users' => $users]]],
            'firewalls' => ['main' => [
                'lazy' => true,
                'provider' => 'profiles',
                'custom_authenticators' => [Login::class],
                'logout' => ['path' => '/logout', 'target' => '/profile'],
            ]],
            'access_control' => [['path' => '^/profile', 'roles' => 'ROLE_USER']],
        ]);
        $c->services()->set(Login::class)->factory([Profiles::class, 'login'])->public();
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->add('home', '/')->controller('kernel::home');
        $routes->add('login', '/login')->controller('kernel::login');
        $routes->add('login_return', '/login/return')->controller('kernel::home');
        $routes->add('logout', '/logout')->controller('kernel::home');
        $routes->add('profile', '/profile')->controller('kernel::profile');
    }

    public function home(): Response
    {
        return new RedirectResponse('/profile');
    }

    public function login(Request $request): Response
    {
        return $this->getContainer()->get(Login::class)->redirect($request);
    }

    public function profile(#[CurrentUser] UserInterface $user): Response
    {
        return new JsonResponse(['profile' => $user->getUserIdentifier()]);
    }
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

/** Plays the person at the real Keycloak sign-in page. Returns where Keycloak sends the browser. */
function signIn(string $authorizeUrl, string $username, string $password): string
{
    $browser = new Client(['cookies' => new CookieJar(), 'allow_redirects' => false, 'http_errors' => false, 'timeout' => 20]);
    $response = $browser->get($authorizeUrl);
    for ($step = 0; $step < 4; ++$step) {
        if ($response->getStatusCode() === 302) {
            return $response->getHeaderLine('Location');
        }
        $html = (string) $response->getBody();
        if (!preg_match('~<form[^>]+action="([^"]*login-actions/authenticate[^"]*)"~', $html, $form)) {
            return 'page:'.$response->getStatusCode();
        }
        $fields = [];
        if (str_contains($html, 'name="username"')) {
            $fields['username'] = $username;
        }
        if (str_contains($html, 'name="password"')) {
            $fields['password'] = $password;
        }
        if (str_contains($html, 'name="credentialId"')) {
            $fields['credentialId'] = '';
        }
        if (!$fields) {
            return 'page:form';
        }
        $response = $browser->post(html_entity_decode($form[1]), ['form_params' => $fields]);
    }

    return 'page:loop';
}

function status(KernelBrowser $app, string $url): array
{
    $app->request('GET', $url);
    $response = $app->getResponse();

    return [$response->getStatusCode(), $response->headers->get('Location'), $response->getContent()];
}

/** One person, one Symfony session: start login, sign in at Keycloak, come back. */
function journey(TrialKernel $kernel, string $username, string $password): array
{
    $app = new KernelBrowser($kernel);
    $app->catchExceptions(true);
    $app->setServerParameters(['HTTPS' => 'on', 'HTTP_HOST' => 'app.idpass.test']);
    [$before] = status($app, APP.'/profile');
    [$code, $authorize] = status($app, APP.'/login');
    if ($code !== 302 || !str_starts_with((string) $authorize, env('IDPASS_P308_ISSUER').'/protocol/openid-connect/auth?')) {
        throw new RuntimeException("login did not go to Keycloak: $code");
    }
    $back = signIn($authorize, $username, $password);
    $result = ['before' => $before, 'keycloak' => str_starts_with($back, APP.'/login/return?') ? 'returned' : $back];
    if ($result['keycloak'] !== 'returned') {
        return [$app, $result];
    }
    [$result['callback'], $result['callbackTarget']] = status($app, $back);
    [$result['profileStatus'], , $body] = status($app, APP.'/profile');
    $result['profile'] = json_decode((string) $body, true)['profile'] ?? null;
    $result['returnUrl'] = $back;

    return [$app, $result];
}

$http = new Client(['timeout' => 10]);
$issuer = env('IDPASS_P308_ISSUER');
putenv('IDPASS_P308_PUBLIC_KEY='.realmKey($http, $issuer));
$kernel = new TrialKernel('test', false);
$kernel->boot();
$report = ['symfony' => Kernel::VERSION, 'php' => PHP_VERSION];

// ID-P308-A: each authorized person lands on their own profile.
[$alice, $report['alice']] = journey($kernel, 'alice', env('IDPASS_P308_ALICE'));
[, $report['bob']] = journey($kernel, 'bob', env('IDPASS_P308_BOB'));

// ID-P308-B: Keycloak knows carol, but this app has no profile for her.
[, $report['carol']] = journey($kernel, 'carol', env('IDPASS_P308_CAROL'));
// A wrong password never reaches the app.
[, $report['wrongPassword']] = journey($kernel, 'alice', 'not-'.env('IDPASS_P308_ALICE'));

// ID-P308-B: after logout the protected path is closed, also for the old cookie and the old return link.
$old = [];
foreach ($alice->getCookieJar()->all() as $cookie) {
    $old[] = $cookie;
}
[$report['logout'], $report['logoutTarget']] = status($alice, APP.'/logout');
[$report['afterLogout']] = status($alice, APP.'/profile');
foreach ($old as $cookie) {
    $alice->getCookieJar()->set(new Cookie($cookie->getName(), $cookie->getValue(), null, $cookie->getPath(), $cookie->getDomain(), $cookie->isSecure(), $cookie->isHttpOnly()));
}
$report['oldCookieRestored'] = count($old) > 0;
[$report['oldCookie']] = status($alice, APP.'/profile');
[$report['replayReturn']] = status($alice, $report['alice']['returnUrl'] ?? APP.'/login/return');
[$report['afterReplay']] = status($alice, APP.'/profile');

unset($report['alice']['returnUrl'], $report['bob']['returnUrl'], $report['carol']['returnUrl']);
echo 'ID-P308 '.json_encode($report, JSON_UNESCAPED_SLASHES)."\n";
