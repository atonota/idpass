<?php

declare(strict_types=1);

require __DIR__.'/vendor/autoload.php';

use Firebase\JWT\JWT;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Idpass\Laravel\Login;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Auth\GenericUser;
use Illuminate\Auth\SessionGuard;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use Illuminate\Session\ArraySessionHandler;
use Illuminate\Session\Store;

final class DemoProvider implements UserProvider
{
    public function retrieveById($identifier) { return null; }
    public function retrieveByToken($identifier, $token) { return null; }
    public function updateRememberToken(Authenticatable $user, $token) {}
    public function retrieveByCredentials(array $credentials) { return null; }
    public function validateCredentials(Authenticatable $user, array $credentials) { return false; }
    public function rehashPasswordIfRequired(Authenticatable $user, array $credentials, bool $force = false) {}
}

const ISSUER = 'https://id.example/realms/laravel';
const CLIENT = 'laravel-demo';
const CALLBACK = 'https://laravel.example/login/return';

function check(bool $condition, string $what): void
{
    if (!$condition) {
        throw new RuntimeException($what);
    }
}

$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$wrongKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$pem = openssl_pkey_get_details($key)['key'];
$ambiguous = [
    'duplicate-state' => 'state=forged',
    'duplicate-code' => 'code=forged',
    'duplicate-issuer' => 'iss=forged',
    'encoded-state' => 'st%61te=forged',
    'encoded-code' => '%63ode=forged',
    'encoded-issuer' => 'i%73s=forged',
    'array-state' => 'state%5B%5D=forged',
    'null-code' => 'code%00other=forged',
];
foreach ([...array_keys($ambiguous), 'state', 'callback', 'issuer', 'signature', 'audience', 'azp', 'expired', 'nonce', 'missing', 'malformed', 'valid'] as $case) {
    $transport = new MockHandler();
    $resolved = 0;
    $resolve = static function (string $issuer, string $subject) use (&$resolved) {
        ++$resolved;
        check($issuer === ISSUER && $subject === 'demo', 'wrong identity');
        return new GenericUser(['id' => $subject, 'password' => null]);
    };
    $login = new Login(ISSUER, CLIENT, CALLBACK, $pem, $resolve, transport: HandlerStack::create($transport));
    $session = new Store('demo', new ArraySessionHandler(10));
    $session->start();
    $before = $session->getId();
    $request = Request::create('https://laravel.example/login');
    $request->setLaravelSession($session);
    parse_str(parse_url($login->redirect($request)->getTargetUrl(), PHP_URL_QUERY), $auth);
    check($auth['redirect_uri'] === CALLBACK && $auth['client_id'] === CLIENT, 'redirect');
    check($auth['response_type'] === 'code' && $auth['scope'] === 'openid', 'OIDC');
    check($auth['code_challenge_method'] === 'S256' && strlen($auth['nonce']) >= 32, 'PKCE/nonce');

    $claims = [
        'iss' => $case === 'issuer' ? 'https://wrong.example' : ISSUER, 'sub' => 'demo',
        'aud' => $case === 'audience' ? 'other' : CLIENT,
        'azp' => $case === 'azp' ? 'other' : CLIENT,
        'iat' => time() - 120, 'exp' => time() + ($case === 'expired' ? -5 : 300),
        'nonce' => $case === 'nonce' ? 'other' : $auth['nonce'],
    ];
    if ($case === 'missing') {
        unset($claims['exp']);
    }
    $response = [
        'access_token' => 'opaque',
        'id_token' => JWT::encode($claims, $case === 'signature' ? $wrongKey : $key, 'RS256'),
    ];
    if ($case === 'malformed') {
        $response['id_token'] = ['not a string'];
    }
    $transport->append(new Response(200, ['Content-Type' => 'application/json'], json_encode($response)));
    $url = $case === 'callback' ? 'https://other.example/return' : CALLBACK;
    $query = http_build_query(['code' => 'one-use', 'state' => $case === 'state' ? 'wrong' : $auth['state'], 'iss' => ISSUER]);
    if (isset($ambiguous[$case])) {
        $query = $ambiguous[$case].'&'.$query;
    }
    $callback = Request::create($url.'?'.$query);
    $callback->setLaravelSession($session);
    $guard = new SessionGuard('web', new DemoProvider(), $session, $callback);
    try {
        $login->authenticate($callback, $guard);
        check($guard->id() === 'demo' && $session->getId() !== $before, 'session not rotated');
        check($case === 'valid' && $resolved === 1, "accepted $case");
    } catch (AuthenticationException $e) {
        check($case !== 'valid' && $resolved === 0, "rejected $case");
        check(!$guard->check() && $session->getId() === $before, 'session created');
        check(count($transport) === (int) (isset($ambiguous[$case]) || in_array($case, ['state', 'callback'], true)), 'unexpected exchange');
        continue;
    }
    $exchange = $transport->getLastRequest();
    check((string) $exchange->getUri() === ISSUER.'/protocol/openid-connect/token', 'token endpoint');
    parse_str((string) $exchange->getBody(), $form);
    check($form['redirect_uri'] === CALLBACK && $form['code'] === 'one-use', 'request mismatch');
    check(JWT::urlsafeB64Encode(hash('sha256', $form['code_verifier'], true)) === $auth['code_challenge'], 'PKCE mismatch');
    try {
        $login->authenticate($callback, $guard);
        throw new RuntimeException('code replayed');
    } catch (AuthenticationException) {
        check($resolved === 1, 'second session');
    }
}
echo "laravel: callback, PKCE, identity, replay and rejection checks passed\n";
