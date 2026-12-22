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
use PhrameCms\User\Http\BearerAuthMiddleware;
use PhrameCms\User\Repository\DatabaseAgentTokenRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AgentTokenManager;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Tests\Support\FixedClock;
use PhrameCms\User\Tests\Support\SpyRequestHandler;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class BearerAuthMiddlewareTest extends TestCase
{
    private Psr17Factory $psr17;
    private FixedClock $clock;
    private AgentTokenManager $tokenManager;
    private BearerAuthMiddleware $middleware;

    protected function setUp(): void
    {
        $this->psr17 = new Psr17Factory();
        $connection = new InMemoryConnection();
        (new UserSchemaInstaller($connection))->install();
        $tokens = new DatabaseAgentTokenRepository($connection);
        $this->clock = new FixedClock(new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC')));
        $this->tokenManager = new AgentTokenManager($tokens, $this->clock);
        $this->middleware = new BearerAuthMiddleware(
            authenticator: $this->tokenManager,
            responseFactory: $this->psr17,
            streamFactory: $this->psr17,
        );
    }

    public function testValidBearerTokenAttachesAuthenticatedActorAndSessionId(): void
    {
        $psr17 = $this->psr17;
        $issued = $this->tokenManager->issue(
            name: 'api-agent',
            scopes: ['entity.content.article.create_draft'],
            onBehalfOf: 'usr-42',
            id: 'tok-api-1',
        );

        $handler = $this->createSpyHandler();

        $request = $psr17->createServerRequest('POST', '/api/articles')
            ->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken)
            ->withHeader('X-Session-Id', 'sess-http-99')
            ->withAttribute(BearerAuthMiddleware::ROUTE_ATTRIBUTE, new Route(
                name: 'articles.create',
                methods: ['POST'],
                path: '/api/articles',
                handler: static fn(ServerRequestInterface $r): ResponseInterface => $psr17->createResponse(200),
            ));

        $response = $this->middleware->process($request, $handler);

        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($handler->called);
        self::assertInstanceOf(AuthenticatedActor::class, $handler->capturedActor);
        self::assertSame('tok-api-1', $handler->capturedActor->id());
        self::assertSame(ActorType::Agent, $handler->capturedActor->type());
        self::assertSame(['entity.content.article.create_draft'], $handler->capturedActor->scopes());
        self::assertSame('usr-42', $handler->capturedActor->onBehalfOf());
        self::assertSame('sess-http-99', $handler->capturedActor->sessionId());

        // Case-insensitive Bearer scheme with blank X-Session-Id yields null sessionId
        $secondHandler = $this->createSpyHandler();
        $secondRequest = $psr17->createServerRequest('GET', '/api/articles')
            ->withHeader('Authorization', 'bearer ' . $issued->plaintextToken)
            ->withHeader('X-Session-Id', '   ');

        $secondResponse = $this->middleware->process($secondRequest, $secondHandler);
        self::assertSame(200, $secondResponse->getStatusCode());
        self::assertInstanceOf(AuthenticatedActor::class, $secondHandler->capturedActor);
        self::assertNull($secondHandler->capturedActor->sessionId());

        // Empty URI path omits RFC 9457 instance field
        $emptyPathHandler = $this->createSpyHandler();
        $emptyPathResponse = $this->middleware->process(
            $psr17->createServerRequest('GET', ''),
            $emptyPathHandler,
        );
        self::assertFalse($emptyPathHandler->called);
        self::assertSame(401, $emptyPathResponse->getStatusCode());
        $emptyPathJson = json_decode((string) $emptyPathResponse->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($emptyPathJson);
        self::assertArrayNotHasKey('instance', $emptyPathJson);
    }

    public function testMissingTokenReturns401Rfc9457OnProtectedRoutes(): void
    {
        $psr17 = $this->psr17;
        $okHandler = static fn(): ResponseInterface => $psr17->createResponse(200);

        foreach ([
            $psr17->createServerRequest('GET', '/api/articles'),
            $psr17->createServerRequest('GET', '/api/articles')->withAttribute(
                BearerAuthMiddleware::ROUTE_ATTRIBUTE,
                new Route('articles.list', ['GET'], '/api/articles', $okHandler, meta: []),
            ),
            $psr17->createServerRequest('GET', '/api/articles')->withAttribute(
                BearerAuthMiddleware::ROUTE_ATTRIBUTE,
                new Route('articles.list', ['GET'], '/api/articles', $okHandler, meta: ['public' => false]),
            ),
            $psr17->createServerRequest('GET', '/api/articles')->withAttribute(
                BearerAuthMiddleware::ROUTE_ATTRIBUTE,
                new Route('articles.list', ['GET'], '/api/articles', $okHandler, meta: ['public' => 'true']),
            ),
        ] as $request) {
            $handler = $this->createSpyHandler();
            $response = $this->middleware->process($request, $handler);

            self::assertFalse($handler->called);
            $this->assertUnauthorizedProblemResponse($response, '/api/articles');
        }
    }

    public function testPublicRouteOptInAllowsMissingCredentialsAndStripsSpoofedActor(): void
    {
        $psr17 = $this->psr17;
        $spoofedActor = new AuthenticatedActor('spoof', ActorType::Human);

        // Route object with meta['public'] === true
        $handler = $this->createSpyHandler();
        $request = $psr17->createServerRequest('GET', '/health')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $spoofedActor)
            ->withAttribute(BearerAuthMiddleware::ANONYMOUS_ATTRIBUTE, true)
            ->withAttribute(
                BearerAuthMiddleware::ROUTE_ATTRIBUTE,
                new Route(
                    'health',
                    ['GET'],
                    '/health',
                    static fn(): ResponseInterface => $psr17->createResponse(200),
                    meta: ['public' => true],
                ),
            );

        $response = $this->middleware->process($request, $handler);
        self::assertSame(200, $response->getStatusCode());
        self::assertTrue($handler->called);
        self::assertNull($handler->capturedActor);
        self::assertFalse($handler->hasAnonymousAttribute);
        self::assertNull($handler->capturedAnonymous);

        // Array-based route metadata fallback
        $arrayHandler = $this->createSpyHandler();
        $arrayRouteRequest = $psr17->createServerRequest('GET', '/health')
            ->withAttribute(BearerAuthMiddleware::ROUTE_ATTRIBUTE, ['meta' => ['public' => true]]);

        $arrayResponse = $this->middleware->process($arrayRouteRequest, $arrayHandler);
        self::assertSame(200, $arrayResponse->getStatusCode());
        self::assertTrue($arrayHandler->called);
        self::assertNull($arrayHandler->capturedActor);
    }

    public function testSessionAuthRoutePassesThroughWithoutAttachingActorWhileNonSessionRoutesRequireBearer(): void
    {
        $psr17 = $this->psr17;
        $spoofedActor = new AuthenticatedActor('spoof', ActorType::Human);

        // Route object with meta['auth'] === 'session' delegates without 401 and strips spoofed actor
        $sessionHandler = $this->createSpyHandler();
        $sessionRequest = $psr17->createServerRequest('GET', '/admin/dashboard')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $spoofedActor)
            ->withAttribute(BearerAuthMiddleware::ANONYMOUS_ATTRIBUTE, true)
            ->withAttribute(
                BearerAuthMiddleware::ROUTE_ATTRIBUTE,
                new Route(
                    'admin.dashboard',
                    ['GET'],
                    '/admin/dashboard',
                    static fn(): ResponseInterface => $psr17->createResponse(200),
                    meta: ['auth' => 'session'],
                ),
            );

        $sessionResponse = $this->middleware->process($sessionRequest, $sessionHandler);
        self::assertSame(200, $sessionResponse->getStatusCode());
        self::assertTrue($sessionHandler->called);
        self::assertNull($sessionHandler->capturedActor);
        self::assertFalse($sessionHandler->hasAnonymousAttribute);
        self::assertNull($sessionHandler->capturedAnonymous);

        // Array-based route metadata fallback for meta['auth'] === 'session'
        $arraySessionHandler = $this->createSpyHandler();
        $arraySessionResponse = $this->middleware->process(
            $psr17->createServerRequest('GET', '/admin/users')
                ->withAttribute(BearerAuthMiddleware::ROUTE_ATTRIBUTE, ['meta' => ['auth' => 'session']]),
            $arraySessionHandler,
        );
        self::assertSame(200, $arraySessionResponse->getStatusCode());
        self::assertTrue($arraySessionHandler->called);
        self::assertNull($arraySessionHandler->capturedActor);

        // Non-session routes (/api/v1/*, /mcp, or non-matching meta['auth']) still strictly return 401
        foreach ([
            $psr17->createServerRequest('GET', '/api/v1/nodes')->withCookieParams(['phrame_session' => 'cookie-val']),
            $psr17->createServerRequest('POST', '/mcp')->withCookieParams(['phrame_session' => 'cookie-val']),
            $psr17->createServerRequest('GET', '/api/v1/nodes')->withAttribute(
                BearerAuthMiddleware::ROUTE_ATTRIBUTE,
                new Route(
                    'api.nodes',
                    ['GET'],
                    '/api/v1/nodes',
                    static fn(): ResponseInterface => $psr17->createResponse(200),
                    meta: ['auth' => 'bearer'],
                ),
            ),
        ] as $protectedRequest) {
            $protectedHandler = $this->createSpyHandler();
            $protectedResponse = $this->middleware->process($protectedRequest, $protectedHandler);
            self::assertFalse($protectedHandler->called);
            $this->assertUnauthorizedProblemResponse($protectedResponse, $protectedRequest->getUri()->getPath());
        }
    }

    public function testExpiredRevokedUnknownAndMalformedTokensReturn401WithoutLeakingDetails(): void
    {
        $psr17 = $this->psr17;
        $issued = $this->tokenManager->issue(
            name: 'ephemeral-bot',
            scopes: ['config.read'],
            expiresAt: new DateTimeImmutable('2026-11-23T13:00:00+00:00', new DateTimeZone('UTC')),
            id: 'tok-ephemeral',
        );
        $revoked = $this->tokenManager->issue('revoked-bot', ['config.read'], id: 'tok-revoked');
        $this->tokenManager->revoke('tok-revoked');

        // Unknown token
        $unknownHandler = $this->createSpyHandler();
        $unknownToken = 'phm_agent_' . str_repeat('0', 64);
        $unknownResponse = $this->middleware->process(
            $psr17->createServerRequest('GET', '/api/config')->withHeader('Authorization', 'Bearer ' . $unknownToken),
            $unknownHandler,
        );
        self::assertFalse($unknownHandler->called);
        $unknownBody = $this->assertUnauthorizedProblemResponse($unknownResponse, '/api/config', $unknownToken);

        // Expired token
        $expiredHandler = $this->createSpyHandler();
        $this->clock->setNow(new DateTimeImmutable('2026-11-23T13:00:00+00:00', new DateTimeZone('UTC')));
        $expiredResponse = $this->middleware->process(
            $psr17->createServerRequest('GET', '/api/config')->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken),
            $expiredHandler,
        );
        self::assertFalse($expiredHandler->called);
        $expiredBody = $this->assertUnauthorizedProblemResponse($expiredResponse, '/api/config', $issued->plaintextToken);

        // Revoked token
        $revokedHandler = $this->createSpyHandler();
        $revokedResponse = $this->middleware->process(
            $psr17->createServerRequest('GET', '/api/config')->withHeader('Authorization', 'Bearer ' . $revoked->plaintextToken),
            $revokedHandler,
        );
        self::assertFalse($revokedHandler->called);
        $revokedBody = $this->assertUnauthorizedProblemResponse($revokedResponse, '/api/config', $revoked->plaintextToken);

        // Never leaks whether token existed vs wrong hash vs expired vs revoked
        self::assertSame($unknownBody, $expiredBody);
        self::assertSame($unknownBody, $revokedBody);

        // Even on a public route, explicit invalid credentials must return 401
        $publicBadHandler = $this->createSpyHandler();
        $publicWithBadToken = $psr17->createServerRequest('GET', '/health')
            ->withAttribute(
                BearerAuthMiddleware::ROUTE_ATTRIBUTE,
                new Route(
                    'health',
                    ['GET'],
                    '/health',
                    static fn(): ResponseInterface => $psr17->createResponse(200),
                    meta: ['public' => true],
                ),
            )
            ->withHeader('Authorization', 'Bearer ' . $revoked->plaintextToken);
        $publicBadResponse = $this->middleware->process($publicWithBadToken, $publicBadHandler);
        self::assertFalse($publicBadHandler->called);
        $this->assertUnauthorizedProblemResponse($publicBadResponse, '/health', $revoked->plaintextToken);

        // Malformed headers (including duplicate Authorization headers where the first header is a valid token)
        $validForDuplicate = $this->tokenManager->issue('dup-valid-bot', ['config.read'], id: 'tok-dup-valid');
        $secondValidForDuplicate = $this->tokenManager->issue('dup-second-bot', ['config.read'], id: 'tok-dup-second');

        foreach ([
            ['Basic dXNlcjpwYXNz'],
            ['Bearer'],
            ['Bearer   '],
            ['Bearer token with spaces'],
            [''],
            ['Bearer one', 'Bearer two'],
            ['Bearer ' . $validForDuplicate->plaintextToken, 'Bearer ' . $secondValidForDuplicate->plaintextToken],
            ['Bearer ' . $validForDuplicate->plaintextToken, 'Bearer invalid'],
        ] as $headerValues) {
            $malformedHandler = $this->createSpyHandler();
            $request = $psr17->createServerRequest('GET', '/api/config');
            foreach ($headerValues as $value) {
                $request = $request->withAddedHeader('Authorization', $value);
            }

            $response = $this->middleware->process($request, $malformedHandler);
            self::assertFalse($malformedHandler->called);
            $rawBody = $this->assertUnauthorizedProblemResponse($response, '/api/config', $validForDuplicate->plaintextToken);
            $decoded = json_decode($rawBody, true, flags: JSON_THROW_ON_ERROR);
            self::assertIsArray($decoded);
            self::assertSame('Invalid authorization header.', $decoded['detail'] ?? null);
        }
    }

    public function testEndToEndIntegrationWithRoutingHttpKernel(): void
    {
        $psr17 = $this->psr17;
        $issued = $this->tokenManager->issue('kernel-bot', ['entity.read'], id: 'tok-kernel');

        $routes = new RouteCollection([
            new Route(
                name: 'health',
                methods: ['GET'],
                path: '/health',
                handler: static fn(): ResponseInterface => $psr17->createResponse(200)
                    ->withBody($psr17->createStream('ok')),
                meta: ['public' => true],
            ),
            new Route(
                name: 'articles.public',
                methods: ['GET'],
                path: '/api/v1/content/article',
                handler: static function (ServerRequestInterface $request) use ($psr17): ResponseInterface {
                    $actor = $request->getAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE);
                    $isAnonymous = $request->getAttribute(BearerAuthMiddleware::ANONYMOUS_ATTRIBUTE);
                    self::assertInstanceOf(AuthenticatedActor::class, $actor);

                    return $psr17->createResponse(200)
                        ->withBody($psr17->createStream($actor->id() . ':' . ($isAnonymous === true ? 'anon' : 'auth')));
                },
                meta: ['optional_auth' => true],
            ),
            new Route(
                name: 'whoami',
                methods: ['GET'],
                path: '/api/whoami',
                handler: static function (ServerRequestInterface $request) use ($psr17): ResponseInterface {
                    $actor = $request->getAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE);
                    self::assertInstanceOf(AuthenticatedActor::class, $actor);

                    return $psr17->createResponse(200)
                        ->withBody($psr17->createStream($actor->id()));
                },
            ),
        ]);

        $kernel = new HttpKernel(
            router: new Router($routes),
            problemDetailsResponder: new ProblemDetailsResponder($psr17, $psr17),
            globalMiddlewares: [$this->middleware],
        );

        $publicRes = $kernel->handle($psr17->createServerRequest('GET', '/health'));
        self::assertSame(200, $publicRes->getStatusCode());
        self::assertSame('ok', (string) $publicRes->getBody());

        $optionalAnonRes = $kernel->handle($psr17->createServerRequest('GET', '/api/v1/content/article'));
        self::assertSame(200, $optionalAnonRes->getStatusCode());
        self::assertSame('anonymous:anon', (string) $optionalAnonRes->getBody());

        $optionalAuthRes = $kernel->handle(
            $psr17->createServerRequest('GET', '/api/v1/content/article')
                ->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken),
        );
        self::assertSame(200, $optionalAuthRes->getStatusCode());
        self::assertSame('tok-kernel:auth', (string) $optionalAuthRes->getBody());

        $unauthRes = $kernel->handle($psr17->createServerRequest('GET', '/api/whoami'));
        $this->assertUnauthorizedProblemResponse($unauthRes, '/api/whoami');

        $authRes = $kernel->handle(
            $psr17->createServerRequest('GET', '/api/whoami')
                ->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken),
        );
        self::assertSame(200, $authRes->getStatusCode());
        self::assertSame('tok-kernel', (string) $authRes->getBody());
    }

    public function testOptionalAuthRouteAttachesAnonymousActorWhenAuthorizationMissingAndRejectsInvalidTokens(): void
    {
        self::assertSame('phrame.anonymous', BearerAuthMiddleware::ANONYMOUS_ATTRIBUTE);

        $psr17 = $this->psr17;
        $issued = $this->tokenManager->issue(
            name: 'reader-agent',
            scopes: ['entity.content.article.read_published'],
            id: 'tok-reader-1',
        );
        $revoked = $this->tokenManager->issue('revoked-reader', ['entity.content.article.read_published'], id: 'tok-revoked-opt');
        $this->tokenManager->revoke('tok-revoked-opt');
        $expired = $this->tokenManager->issue(
            name: 'expired-reader',
            scopes: ['entity.content.article.read_published'],
            expiresAt: new DateTimeImmutable('2026-11-23T12:30:00+00:00', new DateTimeZone('UTC')),
            id: 'tok-expired-opt',
        );

        $spoofedActor = new AuthenticatedActor('usr-admin', ActorType::Human, scopes: ['*']);
        $optionalRoute = new Route(
            name: 'content.list',
            methods: ['GET'],
            path: '/api/v1/content/article',
            handler: static fn(): ResponseInterface => $psr17->createResponse(200),
            meta: ['optional_auth' => true],
        );

        // 1. No Authorization header -> attaches AuthenticatedActor::anonymous() & phrame.anonymous === true (and strips spoofed attributes)
        $anonHandler = $this->createSpyHandler();
        $anonRequest = $psr17->createServerRequest('GET', '/api/v1/content/article')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $spoofedActor)
            ->withAttribute(BearerAuthMiddleware::ANONYMOUS_ATTRIBUTE, false)
            ->withAttribute(BearerAuthMiddleware::ROUTE_ATTRIBUTE, $optionalRoute);
        $anonResponse = $this->middleware->process($anonRequest, $anonHandler);

        self::assertSame(200, $anonResponse->getStatusCode());
        self::assertTrue($anonHandler->called);
        self::assertInstanceOf(AuthenticatedActor::class, $anonHandler->capturedActor);
        self::assertTrue($anonHandler->capturedActor->isAnonymous());
        self::assertSame(AuthenticatedActor::ANONYMOUS_ACTOR_ID, $anonHandler->capturedActor->id());
        self::assertSame([AuthenticatedActor::ANONYMOUS_ROLE_ID], $anonHandler->capturedActor->roleIds());
        self::assertTrue($anonHandler->hasAnonymousAttribute);
        self::assertTrue($anonHandler->capturedAnonymous);

        // Array-based route metadata fallback for optional_auth
        $arrayHandler = $this->createSpyHandler();
        $arrayRequest = $psr17->createServerRequest('GET', '/api/v1/content/article')
            ->withAttribute(BearerAuthMiddleware::ROUTE_ATTRIBUTE, ['meta' => ['optional_auth' => true]]);
        $arrayResponse = $this->middleware->process($arrayRequest, $arrayHandler);

        self::assertSame(200, $arrayResponse->getStatusCode());
        self::assertTrue($arrayHandler->called);
        self::assertInstanceOf(AuthenticatedActor::class, $arrayHandler->capturedActor);
        self::assertTrue($arrayHandler->capturedActor->isAnonymous());
        self::assertTrue($arrayHandler->hasAnonymousAttribute);
        self::assertTrue($arrayHandler->capturedAnonymous);

        // 2. Valid Bearer token on optional_auth route -> attaches real actor and strips spoofed phrame.anonymous
        $authHandler = $this->createSpyHandler();
        $authRequest = $psr17->createServerRequest('GET', '/api/v1/content/article')
            ->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken)
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $spoofedActor)
            ->withAttribute(BearerAuthMiddleware::ANONYMOUS_ATTRIBUTE, true)
            ->withAttribute(BearerAuthMiddleware::ROUTE_ATTRIBUTE, $optionalRoute);
        $authResponse = $this->middleware->process($authRequest, $authHandler);

        self::assertSame(200, $authResponse->getStatusCode());
        self::assertTrue($authHandler->called);
        self::assertInstanceOf(AuthenticatedActor::class, $authHandler->capturedActor);
        self::assertFalse($authHandler->capturedActor->isAnonymous());
        self::assertSame('tok-reader-1', $authHandler->capturedActor->id());
        self::assertSame(ActorType::Agent, $authHandler->capturedActor->type());
        self::assertFalse($authHandler->hasAnonymousAttribute);
        self::assertNull($authHandler->capturedAnonymous);

        // 3. Invalid, revoked, expired, unknown, or malformed Authorization header on optional_auth -> 401 (no silent downgrade)
        $this->clock->setNow(new DateTimeImmutable('2026-11-23T13:00:00+00:00', new DateTimeZone('UTC')));
        foreach ([
            ['Bearer phm_agent_' . str_repeat('0', 64)],
            ['Bearer ' . $revoked->plaintextToken],
            ['Bearer ' . $expired->plaintextToken],
            ['Basic dXNlcjpwYXNz'],
            ['Bearer'],
            ['Bearer   '],
            ['Bearer token with spaces'],
            [''],
            ['Bearer one', 'Bearer two'],
            ['Bearer ' . $issued->plaintextToken, 'Bearer second-token'],
        ] as $headerValues) {
            $badHandler = $this->createSpyHandler();
            $badRequest = $psr17->createServerRequest('GET', '/api/v1/content/article')
                ->withAttribute(BearerAuthMiddleware::ROUTE_ATTRIBUTE, $optionalRoute);
            foreach ($headerValues as $value) {
                $badRequest = $badRequest->withAddedHeader('Authorization', $value);
            }

            $badResponse = $this->middleware->process($badRequest, $badHandler);
            self::assertFalse($badHandler->called);
            $this->assertUnauthorizedProblemResponse($badResponse, '/api/v1/content/article', $issued->plaintextToken);
        }

        // 4. Strict boolean true check: non-true optional_auth values without Authorization return 401
        foreach ([false, 'true', 1] as $nonTrueValue) {
            $strictHandler = $this->createSpyHandler();
            $strictRequest = $psr17->createServerRequest('GET', '/api/v1/content/article')
                ->withAttribute(
                    BearerAuthMiddleware::ROUTE_ATTRIBUTE,
                    new Route(
                        'content.strict',
                        ['GET'],
                        '/api/v1/content/article',
                        static fn(): ResponseInterface => $psr17->createResponse(200),
                        meta: ['optional_auth' => $nonTrueValue],
                    ),
                );
            $strictResponse = $this->middleware->process($strictRequest, $strictHandler);
            self::assertFalse($strictHandler->called);
            $this->assertUnauthorizedProblemResponse($strictResponse, '/api/v1/content/article');
        }
    }

    public function testSessionIdHeaderValidationAcceptsMax191BytesAndRejectsMalformedWith400(): void
    {
        $psr17 = $this->psr17;
        $issued = $this->tokenManager->issue('sess-check-bot', ['entity.read'], id: 'tok-sess-check');

        // Exact 191-byte printable ASCII X-Session-Id succeeds
        $maxSessionId = str_repeat('s', BearerAuthMiddleware::MAX_SESSION_ID_LENGTH);
        $validHandler = $this->createSpyHandler();
        $validResponse = $this->middleware->process(
            $psr17->createServerRequest('GET', '/api/articles')
                ->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken)
                ->withHeader('X-Session-Id', $maxSessionId),
            $validHandler,
        );
        self::assertSame(200, $validResponse->getStatusCode());
        self::assertTrue($validHandler->called);
        self::assertInstanceOf(AuthenticatedActor::class, $validHandler->capturedActor);
        self::assertSame($maxSessionId, $validHandler->capturedActor->sessionId());

        // > 191 bytes, HTAB control char, invalid UTF-8 (obs-text), and duplicate headers via PSR-7 return 400 RFC 9457
        $psr7InvalidSessionHeaderSets = [
            [str_repeat('s', BearerAuthMiddleware::MAX_SESSION_ID_LENGTH + 1)],
            ["sess\ttab"],
            ["sess-\xFF\xFE-bad-utf8"],
            ['sess-one', 'sess-two'],
        ];

        foreach ($psr7InvalidSessionHeaderSets as $headerValues) {
            $badHandler = $this->createSpyHandler();
            $request = $psr17->createServerRequest('GET', '/api/articles')
                ->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken);
            foreach ($headerValues as $value) {
                $request = $request->withAddedHeader('X-Session-Id', $value);
            }

            $response = $this->middleware->process($request, $badHandler);
            $this->assertBadSessionIdResponse($response, $badHandler, '/api/articles', $issued->plaintextToken);
        }

        // Control bytes rejected by Nyholm RFC 7230 validation are still guarded inside BearerAuthMiddleware
        $baseAuthedRequest = $psr17->createServerRequest('GET', '/api/articles')
            ->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken);
        foreach (["sess\x00null", "sess\x1Funit", "sess\x7Fdel", "sess\nline"] as $rawControlSessionId) {
            $badHandler = $this->createSpyHandler();
            $stubRequest = $this->withRawSessionIdHeader($baseAuthedRequest, [$rawControlSessionId]);
            $response = $this->middleware->process($stubRequest, $badHandler);
            $this->assertBadSessionIdResponse($response, $badHandler, '/api/articles', $issued->plaintextToken);
        }

        // Empty URI path omits instance field on 400
        $emptyPathHandler = $this->createSpyHandler();
        $emptyPathResponse = $this->middleware->process(
            $psr17->createServerRequest('GET', '')
                ->withHeader('Authorization', 'Bearer ' . $issued->plaintextToken)
                ->withHeader('X-Session-Id', str_repeat('x', BearerAuthMiddleware::MAX_SESSION_ID_LENGTH + 1)),
            $emptyPathHandler,
        );
        self::assertFalse($emptyPathHandler->called);
        self::assertSame(400, $emptyPathResponse->getStatusCode());
        $emptyPathJson = json_decode((string) $emptyPathResponse->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($emptyPathJson);
        self::assertArrayNotHasKey('instance', $emptyPathJson);
    }

    private function assertBadSessionIdResponse(
        ResponseInterface $response,
        SpyRequestHandler $handler,
        string $expectedInstance,
        string $forbiddenSecret,
    ): void {
        self::assertFalse($handler->called);
        self::assertSame(400, $response->getStatusCode());
        self::assertSame(BearerAuthMiddleware::PROBLEM_CONTENT_TYPE, $response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));

        $rawBody = (string) $response->getBody();
        self::assertStringNotContainsString($forbiddenSecret, $rawBody);
        $decoded = json_decode($rawBody, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame('https://phramecms.org/problems/bad-request', $decoded['type'] ?? null);
        self::assertSame(BearerAuthMiddleware::BAD_REQUEST_TYPE, $decoded['type'] ?? null);
        self::assertSame('Bad Request', $decoded['title'] ?? null);
        self::assertSame(400, $decoded['status'] ?? null);
        self::assertSame('Invalid X-Session-Id header.', $decoded['detail'] ?? null);
        self::assertSame($expectedInstance, $decoded['instance'] ?? null);
    }

    /**
     * @param list<string> $values
     */
    private function withRawSessionIdHeader(ServerRequestInterface $inner, array $values): ServerRequestInterface
    {
        $stub = self::createStub(ServerRequestInterface::class);
        $stub->method('withoutAttribute')->willReturnCallback(static fn(): ServerRequestInterface => $stub);
        $stub->method('getAttribute')->willReturnCallback(
            static fn(string $name, mixed $default = null): mixed => $inner->getAttribute($name, $default),
        );
        $stub->method('getHeader')->willReturnCallback(
            static fn(string $name): array => strcasecmp($name, BearerAuthMiddleware::SESSION_ID_HEADER) === 0
                ? $values
                : $inner->getHeader($name),
        );
        $stub->method('getUri')->willReturn($inner->getUri());

        return $stub;
    }

    private function createSpyHandler(): SpyRequestHandler
    {
        return new SpyRequestHandler($this->psr17);
    }

    private function assertUnauthorizedProblemResponse(
        ResponseInterface $response,
        string $expectedInstance,
        ?string $forbiddenSecret = null,
    ): string {
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('application/problem+json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('Bearer', $response->getHeaderLine('WWW-Authenticate'));

        $rawBody = (string) $response->getBody();
        if ($forbiddenSecret !== null) {
            self::assertStringNotContainsString($forbiddenSecret, $rawBody);
            foreach ($response->getHeaders() as $values) {
                foreach ($values as $value) {
                    self::assertStringNotContainsString($forbiddenSecret, $value);
                }
            }
        }

        $decoded = json_decode($rawBody, true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertSame('https://phramecms.org/problems/unauthorized', $decoded['type'] ?? null);
        self::assertSame(BearerAuthMiddleware::UNAUTHORIZED_TYPE, $decoded['type'] ?? null);
        self::assertSame('Unauthorized', $decoded['title'] ?? null);
        self::assertSame(401, $decoded['status'] ?? null);
        self::assertIsString($decoded['detail'] ?? null);
        self::assertSame($expectedInstance, $decoded['instance'] ?? null);

        return $rawBody;
    }
}
