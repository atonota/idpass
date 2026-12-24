<?php

declare(strict_types=1);

namespace Idpass\Laravel;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GuzzleHttp\HandlerStack;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\Request;
use SocialiteProviders\Keycloak\Provider;
use SocialiteProviders\Manager\Config;
use Symfony\Component\HttpFoundation\RedirectResponse;

final readonly class Login
{
    /** Use the realm's pinned signing key and look up users by (issuer, subject), never email.
     * @param \Closure(string, string): ?Authenticatable $resolve
     */
    public function __construct(
        private string $issuer,
        private string $clientId,
        private string $callback,
        private string $publicKeyPem,
        private \Closure $resolve,
        #[\SensitiveParameter] private ?string $clientSecret = null,
        private ?HandlerStack $transport = null,
    ) {
        if ($clientId === '' || !filter_var($issuer, FILTER_VALIDATE_URL)
            || !preg_match('~^https://[a-zA-Z0-9.-]+(?::[0-9]+)?(?:/[a-zA-Z0-9_-]+)*/realms/[a-zA-Z0-9_-][a-zA-Z0-9._-]*$~D', $issuer)
            || !filter_var($callback, FILTER_VALIDATE_URL) || !str_starts_with($callback, 'https://')
            || strpbrk($callback, '@?#') !== false
        ) {
            throw new \InvalidArgumentException('Invalid Keycloak configuration');
        }
    }

    private function provider(Request $request): Provider
    {
        [$base, $realm] = explode('/realms/', $this->issuer, 2);
        $options = ['allow_redirects' => false, 'timeout' => 10];
        if ($this->transport) {
            $options['handler'] = $this->transport;
        }
        $provider = new Provider($request, $this->clientId, $this->clientSecret, $this->callback, $options);
        $provider->setConfig(new Config($this->clientId, $this->clientSecret, $this->callback, [
            'base_url' => $base, 'realms' => $realm,
        ]));

        return $provider->enablePKCE();
    }

    public function redirect(Request $request): RedirectResponse
    {
        $nonce = bin2hex(random_bytes(32));
        $response = $this->provider($request)->with(['nonce' => $nonce])->redirect();
        $session = $request->session();
        $session->put('idpass.login', [
            'nonce' => $nonce, 'state' => $session->pull('state'),
            'verifier' => $session->pull('code_verifier'), 'expires' => time() + 300,
            'target' => [$this->issuer, $this->clientId, $this->callback],
        ]);

        return $response;
    }

    // PHP collapses duplicate query keys before the framework sees them.
    private function checkCallbackQuery(Request $request): void
    {
        $raw = $request->server->get('QUERY_STRING');
        if (!is_string($raw) || str_contains($raw, ';')) {
            throw new AuthenticationException();
        }
        $parsed = $request->query->all();
        $seen = [];
        foreach (explode('&', $raw) as $pair) {
            [$name, $value] = array_pad(explode('=', $pair, 2), 2, '');
            $name = urldecode($name);
            if (!preg_match('/^[A-Za-z0-9_-]+$/D', $name) || isset($seen[$name])
                || ($parsed[$name] ?? null) !== urldecode($value)
            ) {
                throw new AuthenticationException();
            }
            $seen[$name] = true;
        }
        if (count($seen) !== count($parsed)) {
            throw new AuthenticationException();
        }
    }

    public function authenticate(Request $request, StatefulGuard $guard): Authenticatable
    {
        $this->checkCallbackQuery($request);
        $session = $request->session();
        $pending = $session->get('idpass.login');
        $state = $request->query('state');
        $code = $request->query('code');
        if (!$request->isMethod('GET') || explode('?', $request->getUri(), 2)[0] !== $this->callback
            || !$pending || $pending['expires'] <= time()
            || $pending['target'] !== [$this->issuer, $this->clientId, $this->callback]
            || !is_string($state) || !hash_equals($pending['state'], $state)
            || !$pending['verifier'] || !is_string($code) || $code === ''
            || $request->query->has('error') || $request->query('iss', $this->issuer) !== $this->issuer
        ) {
            throw new AuthenticationException();
        }

        $session->forget('idpass.login');
        $session->put('code_verifier', $pending['verifier']);
        try {
            $response = $this->provider($request)->getAccessTokenResponse($code);
            $subject = $this->subject($response['id_token'] ?? '', $pending['nonce']);
        } catch (\Exception) {
            throw new AuthenticationException();
        } finally {
            $session->forget('code_verifier');
        }
        $user = ($this->resolve)($this->issuer, $subject);
        if (!$user instanceof Authenticatable) {
            throw new AuthenticationException();
        }
        $session->regenerate(true);
        $guard->login($user);

        return $user;
    }

    private function subject(#[\SensitiveParameter] mixed $token, #[\SensitiveParameter] string $nonce): string
    {
        if (!is_string($token) || $token === '') {
            throw new \UnexpectedValueException('Missing ID token');
        }
        $claims = JWT::decode($token, new Key($this->publicKeyPem, 'RS256'));
        $aud = $claims->aud ?? null;
        $audiences = is_string($aud) ? [$aud] : $aud;
        $now = time();
        if (($claims->iss ?? null) !== $this->issuer
            || !is_array($audiences) || !in_array($this->clientId, $audiences, true)
            || ((count($audiences) > 1 || property_exists($claims, 'azp'))
                && ($claims->azp ?? null) !== $this->clientId)
            || !is_int($claims->exp ?? null) || $claims->exp <= $now
            || !is_int($claims->iat ?? null) || $claims->iat > $now
            || !is_string($claims->nonce ?? null) || !hash_equals($nonce, $claims->nonce)
            || !is_string($claims->sub ?? null) || !preg_match('/^[!-~]{1,255}$/D', $claims->sub)
        ) {
            throw new \UnexpectedValueException('Invalid ID token');
        }

        return $claims->sub;
    }
}
