<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Http;

use DateTimeImmutable;
use DateTimeZone;
use Nyholm\Psr7\Factory\Psr17Factory;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\Routing\Http\ProblemDetailsResponder;
use PhrameCms\Routing\HttpKernel;
use PhrameCms\Routing\Route;
use PhrameCms\Routing\RouteCollection;
use PhrameCms\Routing\Router;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Http\BearerAuthMiddleware;
use PhrameCms\User\Http\SessionAuthMiddleware;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Model\UserSession;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseSessionRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Security\SessionManager;
use PhrameCms\User\Tests\Support\FixedClock;
use PhrameCms\User\Tests\Support\SpyRequestHandler;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class SessionAuthMiddlewareTest extends TestCase
{
    private static ?string $adminPasswordHash = null;

    private Psr17Factory $psr17;
    private FixedClock $clock;
    private DatabaseUserRepository $users;
    private DatabaseSessionRepository $sessions;
    private SessionManager $sessionManager;
    private SessionAuthMiddleware $middleware;
    private InMemoryConnection $connection;

    protected function setUp(): void
    {
        $this->psr17 = new Psr17Factory();
        $this->connection = new InMemoryConnection();
        (new UserSchemaInstaller($this->connection))->install();

        $this->users = new DatabaseUserRepository($this->connection);
        $roles = new DatabaseRoleRepository($this->connection);
        $this->sessions = new DatabaseSessionRepository($this->connection);
        $this->clock = new FixedClock(new DateTimeImmutable('2026-11-24T12:00:00+00:00', new DateTimeZone('UTC')));
        $this->sessionManager = new SessionManager($this->sessions, $this->users, $this->clock);

        $roles->save(new Role('role-editor', 'editor', 'Editor', ['entity.write']));
        $now = $this->clock->now();
        $this->users->save(new User(
            id: 'usr-admin',
            username: 'admin',
            email: 'admin@example.com',
            active: true,
            roleIds: ['role-editor'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: self::$adminPasswordHash ??= $this->users->hashPassword('super-secret-pass'),
        ));

        $this->middleware = new SessionAuthMiddleware(
            authenticator: $this->sessionManager,
            responseFactory: $this->psr17,
            streamFactory: $this->psr17,
        );
    }

    public function testMissingCookieRedirectsToLoginWithoutClearingCookie(): void
    {
        $handler = $this->createSpyHandler();
        $request = $this->psr17->createServerRequest('GET', 'http://localhost/admin/dashboard')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, new AuthenticatedActor('spoof', ActorType::Human));

        $response = $this->middleware->process($request, $handler);

        self::assertFalse($handler->called);
        self::assertSame(302, $response->getStatusCode());
        self::assertSame('/admin/login', $response->getHeaderLine('Location'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('', $response->getHeaderLine('Set-Cookie'));
    }

    public function testInvalidExpiredAndRevokedCookiesRedirectAndClearCookie(): void
    {
        $issued = $this->sessionManager->loginWithPassword('admin', 'super-secret-pass', ttlSeconds: 600);

        // Invalid token over HTTPS clears cookie with Secure flag
        $invalidHandler = $this->createSpyHandler();
        $invalidResponse = $this->middleware->process(
            $this->psr17->createServerRequest('GET', 'https://cms.example.com/admin')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => 'bogus-token']),
            $invalidHandler,
        );
        self::assertFalse($invalidHandler->called);
        self::assertSame(302, $invalidResponse->getStatusCode());
        self::assertSame('/admin/login', $invalidResponse->getHeaderLine('Location'));
        self::assertSame(
            'phrame_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; SameSite=Lax; Path=/; Secure',
            $invalidResponse->getHeaderLine('Set-Cookie'),
        );
        self::assertStringNotContainsString('bogus-token', $invalidResponse->getHeaderLine('Set-Cookie'));

        // Empty cookie value over HTTP clears cookie without Secure flag
        $emptyHandler = $this->createSpyHandler();
        $emptyResponse = $this->middleware->process(
            $this->psr17->createServerRequest('GET', 'http://localhost/admin')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => '']),
            $emptyHandler,
        );
        self::assertFalse($emptyHandler->called);
        self::assertSame(302, $emptyResponse->getStatusCode());
        self::assertSame(
            'phrame_session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; SameSite=Lax; Path=/',
            $emptyResponse->getHeaderLine('Set-Cookie'),
        );

        // Revoked session redirects and clears cookie
        $this->sessionManager->logout($issued->plaintextToken);
        $revokedHandler = $this->createSpyHandler();
        $revokedResponse = $this->middleware->process(
            $this->psr17->createServerRequest('GET', 'http://localhost/admin')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken]),
            $revokedHandler,
        );
        self::assertFalse($revokedHandler->called);
        self::assertSame(302, $revokedResponse->getStatusCode());
        self::assertNotSame('', $revokedResponse->getHeaderLine('Set-Cookie'));

        // Expired session redirects and clears cookie using custom loginPath & explicit secureCookie
        $shortLived = $this->sessionManager->loginWithPassword('admin', 'super-secret-pass', ttlSeconds: 60);
        $this->clock->setNow($this->clock->now()->modify('+60 seconds'));
        $customMiddleware = new SessionAuthMiddleware(
            authenticator: $this->sessionManager,
            responseFactory: $this->psr17,
            streamFactory: $this->psr17,
            loginPath: '/custom/signin',
            cookieName: 'custom_sess',
            cookiePath: '/custom',
            secureCookie: true,
        );
        $expiredHandler = $this->createSpyHandler();
        $expiredResponse = $customMiddleware->process(
            $this->psr17->createServerRequest('GET', 'http://localhost/custom/home')
                ->withCookieParams(['custom_sess' => $shortLived->plaintextToken]),
            $expiredHandler,
        );
        self::assertFalse($expiredHandler->called);
        self::assertSame(302, $expiredResponse->getStatusCode());
        self::assertSame('/custom/signin', $expiredResponse->getHeaderLine('Location'));
        self::assertSame(
            'custom_sess=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; SameSite=Lax; Path=/custom; Secure',
            $expiredResponse->getHeaderLine('Set-Cookie'),
        );
    }

    public function testValidCookieGetPassesWithActorAndSession(): void
    {
        $issued = $this->sessionManager->loginWithPassword('admin', 'super-secret-pass');
        $handler = $this->createSpyHandler();

        $request = $this->psr17->createServerRequest('GET', '/admin/content')
            ->withAttribute(BearerAuthMiddleware::ANONYMOUS_ATTRIBUTE, true)
            ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken]);

        $response = $this->middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($handler->called);
        self::assertFalse($handler->hasAnonymousAttribute);
        self::assertNull($handler->capturedAnonymous);
        self::assertInstanceOf(AuthenticatedActor::class, $handler->capturedActor);
        self::assertSame('usr-admin', $handler->capturedActor->id());
        self::assertSame(ActorType::Human, $handler->capturedActor->type());
        self::assertSame(['role-editor'], $handler->capturedActor->roleIds());
        self::assertSame($issued->session->id, $handler->capturedActor->sessionId());

        self::assertInstanceOf(UserSession::class, $handler->capturedSession);
        self::assertSame($issued->session->id, $handler->capturedSession->id);
        self::assertSame($issued->session->csrfToken, $handler->capturedSession->csrfToken);
    }

    public function testMutatingRequestsEnforceCsrfViaBodyFieldOrHeader(): void
    {
        $issued = $this->sessionManager->loginWithPassword('admin', 'super-secret-pass');

        // Missing CSRF across all mutating methods (including lowercase/mixed-case) returns 403 RFC 9457
        foreach (['POST', 'PUT', 'PATCH', 'DELETE', 'post', 'put', 'Patch', 'delete'] as $method) {
            $handler = $this->createSpyHandler();
            $response = $this->middleware->process(
                $this->psr17->createServerRequest($method, '/admin/content/1')
                    ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken]),
                $handler,
            );
            self::assertFalse($handler->called);
            $this->assertForbiddenCsrfResponse($response, '/admin/content/1', $issued->session->csrfToken);
        }

        // Lowercase mutating method with valid CSRF token passes
        $lowercaseValidHandler = $this->createSpyHandler();
        $lowercaseValidResponse = $this->middleware->process(
            $this->psr17->createServerRequest('post', '/admin/content')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken])
                ->withParsedBody([SessionAuthMiddleware::CSRF_FIELD => $issued->session->csrfToken]),
            $lowercaseValidHandler,
        );
        self::assertSame(200, $lowercaseValidResponse->getStatusCode());
        self::assertTrue($lowercaseValidHandler->called);

        // Wrong _csrf in parsed body returns 403 (even if valid header is also attached)
        $wrongBodyHandler = $this->createSpyHandler();
        $wrongBodyResponse = $this->middleware->process(
            $this->psr17->createServerRequest('POST', '/admin/content')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken])
                ->withParsedBody([SessionAuthMiddleware::CSRF_FIELD => 'wrong-csrf'])
                ->withHeader(SessionAuthMiddleware::CSRF_HEADER, $issued->session->csrfToken),
            $wrongBodyHandler,
        );
        self::assertFalse($wrongBodyHandler->called);
        $this->assertForbiddenCsrfResponse($wrongBodyResponse, '/admin/content', $issued->session->csrfToken);

        // Non-string _csrf in parsed body returns 403
        $nonStringBodyHandler = $this->createSpyHandler();
        $nonStringBodyResponse = $this->middleware->process(
            $this->psr17->createServerRequest('POST', '')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken])
                ->withParsedBody([SessionAuthMiddleware::CSRF_FIELD => ['not-a-string']]),
            $nonStringBodyHandler,
        );
        self::assertFalse($nonStringBodyHandler->called);
        self::assertSame(403, $nonStringBodyResponse->getStatusCode());
        $emptyPathJson = json_decode((string) $nonStringBodyResponse->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($emptyPathJson);
        self::assertArrayNotHasKey('instance', $emptyPathJson);

        // Wrong X-CSRF-Token header returns 403
        $wrongHeaderHandler = $this->createSpyHandler();
        $wrongHeaderResponse = $this->middleware->process(
            $this->psr17->createServerRequest('DELETE', '/admin/content/1')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken])
                ->withHeader(SessionAuthMiddleware::CSRF_HEADER, 'invalid-header-csrf'),
            $wrongHeaderHandler,
        );
        self::assertFalse($wrongHeaderHandler->called);
        $this->assertForbiddenCsrfResponse($wrongHeaderResponse, '/admin/content/1', $issued->session->csrfToken);

        // Matching _csrf in parsed body passes with actor & session
        $validBodyHandler = $this->createSpyHandler();
        $validBodyResponse = $this->middleware->process(
            $this->psr17->createServerRequest('POST', '/admin/content')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken])
                ->withParsedBody([SessionAuthMiddleware::CSRF_FIELD => $issued->session->csrfToken]),
            $validBodyHandler,
        );
        self::assertSame(200, $validBodyResponse->getStatusCode());
        self::assertTrue($validBodyHandler->called);
        self::assertInstanceOf(AuthenticatedActor::class, $validBodyHandler->capturedActor);
        self::assertInstanceOf(UserSession::class, $validBodyHandler->capturedSession);

        // Matching X-CSRF-Token header passes with actor & session
        $validHeaderHandler = $this->createSpyHandler();
        $validHeaderResponse = $this->middleware->process(
            $this->psr17->createServerRequest('PATCH', '/admin/content/1')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issued->plaintextToken])
                ->withHeader(SessionAuthMiddleware::CSRF_HEADER, $issued->session->csrfToken),
            $validHeaderHandler,
        );
        self::assertSame(200, $validHeaderResponse->getStatusCode());
        self::assertTrue($validHeaderHandler->called);
        self::assertInstanceOf(AuthenticatedActor::class, $validHeaderHandler->capturedActor);
        self::assertInstanceOf(UserSession::class, $validHeaderHandler->capturedSession);
    }

    public function testConstructorRejectsInvalidLoginPathAndCookieConfig(): void
    {
        foreach (['', "/admin/login\r\nSet-Cookie: evil=1"] as $badPath) {
            try {
                new SessionAuthMiddleware(
                    authenticator: $this->sessionManager,
                    responseFactory: $this->psr17,
                    streamFactory: $this->psr17,
                    loginPath: $badPath,
                );
                self::fail('Expected UserException for invalid loginPath.');
            } catch (UserException) {
                $this->addToAssertionCount(1);
            }
        }

        try {
            new SessionAuthMiddleware(
                authenticator: $this->sessionManager,
                responseFactory: $this->psr17,
                streamFactory: $this->psr17,
                cookieName: 'bad;name',
            );
            self::fail('Expected UserException for invalid cookieName.');
        } catch (UserException) {
            $this->addToAssertionCount(1);
        }

        try {
            new SessionAuthMiddleware(
                authenticator: $this->sessionManager,
                responseFactory: $this->psr17,
                streamFactory: $this->psr17,
                cookiePath: 'relative/path',
            );
            self::fail('Expected UserException for invalid cookiePath.');
        } catch (UserException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testEndToEndHttpKernelSeparatesSessionAndBearerRoutes(): void
    {
        $psr17 = $this->psr17;
        $agentTokens = new DatabaseAgentTokenRepository($this->connection);
        $tokenManager = new AgentTokenManager($agentTokens, $this->clock);
        $bearerMiddleware = new BearerAuthMiddleware($tokenManager, $psr17, $psr17);

        $issuedSession = $this->sessionManager->loginWithPassword('admin', 'super-secret-pass');
        $issuedAgent = $tokenManager->issue('api-bot', ['entity.read'], id: 'tok-api');

        $routes = new RouteCollection([
            new Route(
                name: 'admin.dashboard',
                methods: ['GET'],
                path: '/admin/dashboard',
                handler: static function (ServerRequestInterface $request) use ($psr17): ResponseInterface {
                    $actor = $request->getAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE);
                    $session = $request->getAttribute(SessionAuthMiddleware::SESSION_ATTRIBUTE);
                    self::assertInstanceOf(AuthenticatedActor::class, $actor);
                    self::assertInstanceOf(UserSession::class, $session);

                    return $psr17->createResponse(200)
                        ->withBody($psr17->createStream($actor->id() . ':' . $session->id));
                },
                middlewares: [SessionAuthMiddleware::class],
                meta: ['auth' => 'session'],
            ),
            new Route(
                name: 'api.items',
                methods: ['GET'],
                path: '/api/v1/items',
                handler: static fn(): ResponseInterface => $psr17->createResponse(200)
                    ->withBody($psr17->createStream('api-ok')),
            ),
            new Route(
                name: 'mcp.endpoint',
                methods: ['POST'],
                path: '/mcp',
                handler: static fn(): ResponseInterface => $psr17->createResponse(200)
                    ->withBody($psr17->createStream('mcp-ok')),
            ),
        ]);

        $sessionMiddleware = $this->middleware;
        $container = new class ($sessionMiddleware) implements ContainerInterface {
            public function __construct(private readonly SessionAuthMiddleware $middleware) {}

            public function get(string $id): mixed
            {
                return $this->middleware;
            }

            public function has(string $id): bool
            {
                return $id === SessionAuthMiddleware::class;
            }
        };

        $kernel = new HttpKernel(
            router: new Router($routes),
            problemDetailsResponder: new ProblemDetailsResponder($psr17, $psr17),
            container: $container,
            globalMiddlewares: [$bearerMiddleware],
        );

        // Admin session route redirects when unauthenticated (does NOT return 401 from BearerAuthMiddleware)
        $unauthAdmin = $kernel->handle($psr17->createServerRequest('GET', '/admin/dashboard'));
        self::assertSame(302, $unauthAdmin->getStatusCode());
        self::assertSame('/admin/login', $unauthAdmin->getHeaderLine('Location'));

        // Admin session route succeeds with session cookie
        $authAdmin = $kernel->handle(
            $psr17->createServerRequest('GET', '/admin/dashboard')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issuedSession->plaintextToken]),
        );
        self::assertSame(200, $authAdmin->getStatusCode());
        self::assertSame('usr-admin:' . $issuedSession->session->id, (string) $authAdmin->getBody());

        // Session cookie MUST NEVER grant access to /api/v1/* or /mcp!
        $apiWithCookie = $kernel->handle(
            $psr17->createServerRequest('GET', '/api/v1/items')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issuedSession->plaintextToken]),
        );
        self::assertSame(401, $apiWithCookie->getStatusCode());

        $mcpWithCookie = $kernel->handle(
            $psr17->createServerRequest('POST', '/mcp')
                ->withCookieParams([SessionAuthMiddleware::DEFAULT_COOKIE_NAME => $issuedSession->plaintextToken]),
        );
        self::assertSame(401, $mcpWithCookie->getStatusCode());

        // Bearer token still works on /api/v1/* and /mcp
        $apiWithBearer = $kernel->handle(
            $psr17->createServerRequest('GET', '/api/v1/items')
                ->withHeader('Authorization', 'Bearer ' . $issuedAgent->plaintextToken),
        );
        self::assertSame(200, $apiWithBearer->getStatusCode());
        self::assertSame('api-ok', (string) $apiWithBearer->getBody());
    }

    private function createSpyHandler(): SpyRequestHandler
    {
        return new SpyRequestHandler($this->psr17);
    }

    private function assertForbiddenCsrfResponse(
        ResponseInterface $response,
        string $expectedInstance,
        string $forbiddenSecret,
    ): void {
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('application/problem+json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));

        $rawBody = (string) $response->getBody();
        self::assertStringNotContainsString($forbiddenSecret, $rawBody);

        $decoded = json_decode($rawBody, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame('https://phramecms.org/problems/forbidden', $decoded['type'] ?? null);
        self::assertSame(SessionAuthMiddleware::FORBIDDEN_TYPE, $decoded['type'] ?? null);
        self::assertSame('Forbidden', $decoded['title'] ?? null);
        self::assertSame(403, $decoded['status'] ?? null);
        self::assertSame('Invalid or missing CSRF token.', $decoded['detail'] ?? null);
        self::assertSame($expectedInstance, $decoded['instance'] ?? null);
    }
}
