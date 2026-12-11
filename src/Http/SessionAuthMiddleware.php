<?php

declare(strict_types=1);

namespace PhrameCms\User\Http;

use PhrameCms\User\Contract\SessionAuthenticatorInterface;
use PhrameCms\User\Exception\AuthenticationException;
use PhrameCms\User\Exception\UserException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class SessionAuthMiddleware implements MiddlewareInterface
{
    public const string SESSION_ATTRIBUTE = 'phrame.session';
    public const string DEFAULT_COOKIE_NAME = SessionCookie::DEFAULT_NAME;
    public const string DEFAULT_LOGIN_PATH = '/admin/login';
    public const string CSRF_FIELD = '_csrf';
    public const string CSRF_HEADER = 'X-CSRF-Token';
    public const string FORBIDDEN_TYPE = 'https://phramecms.dev/problems/forbidden';

    /** @var list<string> */
    private const array MUTATING_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

    /**
     * @throws UserException
     */
    public function __construct(
        private SessionAuthenticatorInterface $authenticator,
        private ResponseFactoryInterface $responseFactory,
        private StreamFactoryInterface $streamFactory,
        private string $loginPath = self::DEFAULT_LOGIN_PATH,
        private string $cookieName = self::DEFAULT_COOKIE_NAME,
        private string $cookiePath = SessionCookie::DEFAULT_PATH,
        private ?bool $secureCookie = null,
    ) {
        if ($loginPath === '' || preg_match('/[\x00-\x1F\x7F]/', $loginPath) === 1) {
            throw new UserException('Invalid login redirect path.');
        }

        // Eagerly validate cookie name and path at construction time to fail fast on misconfiguration.
        SessionCookie::clearCookieHeader(name: $cookieName, path: $cookiePath, secure: true);
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $request = $request
            ->withoutAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE)
            ->withoutAttribute(BearerAuthMiddleware::ANONYMOUS_ATTRIBUTE)
            ->withoutAttribute(self::SESSION_ATTRIBUTE);

        $cookies = $request->getCookieParams();
        $hasCookie = array_key_exists($this->cookieName, $cookies);
        $rawToken = $hasCookie ? $cookies[$this->cookieName] : null;

        if (!is_string($rawToken) || $rawToken === '') {
            return $this->redirectToLogin($request, clearCookie: $hasCookie);
        }

        try {
            $authenticated = $this->authenticator->authenticate($rawToken);
        } catch (AuthenticationException) {
            return $this->redirectToLogin($request, clearCookie: true);
        }

        if (in_array(strtoupper($request->getMethod()), self::MUTATING_METHODS, true)) {
            $csrfCandidate = self::extractCsrfToken($request);

            if ($csrfCandidate === null || !$this->authenticator->verifyCsrf($authenticated->session, $csrfCandidate)) {
                return $this->forbiddenCsrfResponse($request);
            }
        }

        return $handler->handle(
            $request
                ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $authenticated->actor)
                ->withAttribute(self::SESSION_ATTRIBUTE, $authenticated->session),
        );
    }

    private static function extractCsrfToken(ServerRequestInterface $request): ?string
    {
        $parsedBody = $request->getParsedBody();

        if (is_array($parsedBody) && array_key_exists(self::CSRF_FIELD, $parsedBody)) {
            $bodyToken = $parsedBody[self::CSRF_FIELD];

            return is_string($bodyToken) && $bodyToken !== '' ? $bodyToken : null;
        }

        $headerToken = trim($request->getHeaderLine(self::CSRF_HEADER));

        return $headerToken !== '' ? $headerToken : null;
    }

    private function redirectToLogin(ServerRequestInterface $request, bool $clearCookie): ResponseInterface
    {
        $response = $this->responseFactory
            ->createResponse(302)
            ->withHeader('Location', $this->loginPath)
            ->withHeader('Cache-Control', 'no-store');

        if ($clearCookie) {
            $response = $response->withHeader(
                'Set-Cookie',
                SessionCookie::clearCookieHeader(
                    name: $this->cookieName,
                    path: $this->cookiePath,
                    secure: $this->resolveSecureFlag($request),
                ),
            );
        }

        return $response;
    }

    private function resolveSecureFlag(ServerRequestInterface $request): bool
    {
        if ($this->secureCookie !== null) {
            return $this->secureCookie;
        }

        return strtolower($request->getUri()->getScheme()) === 'https';
    }

    private function forbiddenCsrfResponse(ServerRequestInterface $request): ResponseInterface
    {
        $problem = [
            'type' => self::FORBIDDEN_TYPE,
            'title' => 'Forbidden',
            'status' => 403,
            'detail' => 'Invalid or missing CSRF token.',
        ];

        $path = $request->getUri()->getPath();
        if ($path !== '') {
            $problem['instance'] = $path;
        }

        $payload = json_encode(
            $problem,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE,
        );

        return $this->responseFactory
            ->createResponse(403)
            ->withHeader('Content-Type', BearerAuthMiddleware::PROBLEM_CONTENT_TYPE)
            ->withHeader('Cache-Control', 'no-store')
            ->withBody($this->streamFactory->createStream($payload));
    }
}
