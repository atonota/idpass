<?php

declare(strict_types=1);

namespace Idpass\Symfony;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GuzzleHttp\Client;
use GuzzleHttp\HandlerStack;
use KnpU\OAuth2ClientBundle\Client\OAuth2PKCEClient;
use League\OAuth2\Client\Provider\GenericProvider;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

final class Login extends AbstractAuthenticator
{
    /** Register as a stateful firewall authenticator. Pin the realm signing key.
     * @param \Closure(string, string): ?UserInterface $resolve Load by issuer and subject, never email.
     */
    public function __construct(
        private readonly string $issuer,
        private readonly string $clientId,
        private readonly string $callback,
        private readonly string $publicKeyPem,
        private readonly \Closure $resolve,
        #[\SensitiveParameter] private readonly ?string $clientSecret = null,
        private readonly ?HandlerStack $transport = null,
    ) {
        if ($clientId === '' || !filter_var($issuer, FILTER_VALIDATE_URL)
            || !preg_match('~^https://[a-zA-Z0-9.-]+(?::[0-9]+)?(?:/[a-zA-Z0-9_-]+)*/realms/[a-zA-Z0-9_-][a-zA-Z0-9._-]*$~D', $issuer)
            || !filter_var($callback, FILTER_VALIDATE_URL) || !str_starts_with($callback, 'https://')
            || strpbrk($callback, '@?#') !== false
        ) {
            throw new \InvalidArgumentException('Invalid Keycloak configuration');
        }
    }

    private function client(Request $request): OAuth2PKCEClient
    {
        $base = $this->issuer.'/protocol/openid-connect/';
        $options = ['allow_redirects' => false, 'timeout' => 10];
        if ($this->transport) {
            $options['handler'] = $this->transport;
        }
        $provider = new GenericProvider([
            'clientId' => $this->clientId,
            'clientSecret' => $this->clientSecret,
            'redirectUri' => $this->callback,
            'urlAuthorize' => $base.'auth',
            'urlAccessToken' => $base.'token',
            'urlResourceOwnerDetails' => $base.'userinfo',
        ], ['httpClient' => new Client($options)]);
        $stack = new RequestStack();
        $stack->push($request);

        return new OAuth2PKCEClient($provider, $stack);
    }

    public function redirect(Request $request): RedirectResponse
    {
        $nonce = bin2hex(random_bytes(32));
        $response = $this->client($request)->redirect(['openid'], ['nonce' => $nonce]);
        $session = $request->getSession();
        $session->set('idpass.login', [
            'nonce' => $nonce, 'state' => $session->get(OAuth2PKCEClient::OAUTH2_SESSION_STATE_KEY),
            'expires' => time() + 300, 'target' => [$this->issuer, $this->clientId, $this->callback],
        ]);

        return $response;
    }

    public function supports(Request $request): bool
    {
        return $request->isMethod('GET') && explode('?', $request->getUri(), 2)[0] === $this->callback;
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

    public function authenticate(Request $request): SelfValidatingPassport
    {
        $this->checkCallbackQuery($request);
        $session = $request->getSession();
        $pending = $session->get('idpass.login');
        $state = $request->query->get('state');
        if (!$this->supports($request) || !$pending || $pending['expires'] <= time()
            || $pending['target'] !== [$this->issuer, $this->clientId, $this->callback]
            || !is_string($state) || !hash_equals($pending['state'], $state)
            || !$request->query->get('code') || $request->query->has('error')
            || $request->query->get('iss', $this->issuer) !== $this->issuer
        ) {
            throw new AuthenticationException();
        }

        $session->remove('idpass.login');
        try {
            $tokens = $this->client($request)->getAccessToken()->getValues();
            $subject = $this->subject($tokens['id_token'] ?? '', $pending['nonce']);
        } catch (\Exception) {
            throw new AuthenticationException();
        }
        $user = ($this->resolve)($this->issuer, $subject);
        if (!$user instanceof UserInterface) {
            throw new AuthenticationException();
        }

        return new SelfValidatingPassport(new UserBadge($user->getUserIdentifier(), static fn () => $user));
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        return new RedirectResponse('/');
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        return new Response('', Response::HTTP_UNAUTHORIZED);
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
