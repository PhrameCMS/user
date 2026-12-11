<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Http;

use DateTimeImmutable;
use DateTimeZone;
use Nyholm\Psr7\Factory\Psr17Factory;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\Routing\HttpKernel;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Http\BearerAuthMiddleware;
use PhrameCms\User\Http\HttpRequestContext;
use PhrameCms\User\Http\SessionAuthMiddleware;
use PhrameCms\User\Model\UserSession;
use PhrameCms\User\Security\AuthenticatedActor;
use PHPUnit\Framework\TestCase;
use stdClass;

final class HttpRequestContextTest extends TestCase
{
    public function testConstantsMatchRoutingContractAndDefaults(): void
    {
        self::assertSame(HttpKernel::CORRELATION_ID_ATTRIBUTE, HttpRequestContext::CORRELATION_ID_ATTRIBUTE);
        self::assertSame('http-request', HttpRequestContext::DEFAULT_CORRELATION_ID);
    }

    public function testFromRequestExtractsActorSessionAndCorrelationId(): void
    {
        $psr17 = new Psr17Factory();
        $actor = new AuthenticatedActor(id: 'usr_1', type: ActorType::Human, scopes: ['*']);
        $now = new DateTimeImmutable('2026-01-01T00:00:00Z', new DateTimeZone('UTC'));
        $session = new UserSession(
            id: 'ses_1',
            userId: 'usr_1',
            csrfToken: 'csrf-token-123',
            expiresAt: $now->modify('+1 hour'),
            revokedAt: null,
            lastSeenAt: null,
            createdAt: $now,
        );

        $request = $psr17->createServerRequest('GET', 'http://localhost/portal/account')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $actor)
            ->withAttribute(SessionAuthMiddleware::SESSION_ATTRIBUTE, $session)
            ->withAttribute(HttpRequestContext::CORRELATION_ID_ATTRIBUTE, '  req-corr-42  ');

        $ctx = HttpRequestContext::fromRequest($request, 'fallback-corr');

        self::assertSame($actor, $ctx->actor);
        self::assertSame($session, $ctx->session);
        self::assertSame('req-corr-42', $ctx->correlationId);
        self::assertSame('csrf-token-123', $ctx->csrfToken());

        $execCtx = $ctx->toExecutionContext();
        self::assertSame($actor, $execCtx->actor);
        self::assertSame('req-corr-42', $execCtx->correlationId);
        self::assertFalse($execCtx->dryRun);
        self::assertNull($execCtx->idempotencyKey);

        $dryRunCtx = $ctx->toExecutionContext(dryRun: true, idempotencyKey: 'idem-99');
        self::assertSame($actor, $dryRunCtx->actor);
        self::assertSame('req-corr-42', $dryRunCtx->correlationId);
        self::assertTrue($dryRunCtx->dryRun);
        self::assertSame('idem-99', $dryRunCtx->idempotencyKey);
    }

    public function testFromRequestFallsBackToDefaultCorrelationIdAndHandlesMissingOrInvalidSession(): void
    {
        $psr17 = new Psr17Factory();
        $actor = new AuthenticatedActor(id: 'usr_2', type: ActorType::Human, scopes: ['entity.read']);

        $request = $psr17->createServerRequest('GET', 'http://localhost/portal/account')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $actor)
            ->withAttribute(HttpRequestContext::CORRELATION_ID_ATTRIBUTE, '   ');

        $ctx = HttpRequestContext::fromRequest($request, '  custom-default-corr  ');

        self::assertSame($actor, $ctx->actor);
        self::assertNull($ctx->session);
        self::assertSame('custom-default-corr', $ctx->correlationId);
        self::assertSame('', $ctx->csrfToken());

        // Non-string correlation attribute and non-UserSession session attribute are ignored cleanly
        $nonStringRequest = $psr17->createServerRequest('GET', 'http://localhost/portal/account')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $actor)
            ->withAttribute(SessionAuthMiddleware::SESSION_ATTRIBUTE, 'not-a-session')
            ->withAttribute(HttpRequestContext::CORRELATION_ID_ATTRIBUTE, 12345);

        $nonStringCtx = HttpRequestContext::fromRequest($nonStringRequest, '  arg-default  ');

        self::assertNull($nonStringCtx->session);
        self::assertSame('', $nonStringCtx->csrfToken());
        self::assertSame('arg-default', $nonStringCtx->correlationId);
    }

    public function testFromRequestFallsBackToClassDefaultCorrelationId(): void
    {
        $psr17 = new Psr17Factory();
        $actor = new AuthenticatedActor(id: 'usr_3', type: ActorType::Human, scopes: []);

        $request = $psr17->createServerRequest('GET', 'http://localhost/portal/account')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $actor);

        $ctxWithBlankArg = HttpRequestContext::fromRequest($request, '   ');
        self::assertSame(HttpRequestContext::DEFAULT_CORRELATION_ID, $ctxWithBlankArg->correlationId);

        $ctxWithDefaultArg = HttpRequestContext::fromRequest($request);
        self::assertSame(HttpRequestContext::DEFAULT_CORRELATION_ID, $ctxWithDefaultArg->correlationId);
    }

    public function testFromRequestThrowsWhenActorIsMissing(): void
    {
        $psr17 = new Psr17Factory();
        $request = $psr17->createServerRequest('GET', 'http://localhost/portal/account');

        $this->expectException(UserException::class);
        $this->expectExceptionMessage('Authenticated actor is required');

        HttpRequestContext::fromRequest($request, 'test-corr');
    }

    public function testFromRequestThrowsWhenActorIsInvalidType(): void
    {
        $psr17 = new Psr17Factory();
        $request = $psr17->createServerRequest('GET', 'http://localhost/portal/account')
            ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, new stdClass());

        $this->expectException(UserException::class);
        $this->expectExceptionMessage('Authenticated actor is required');

        HttpRequestContext::fromRequest($request);
    }

    public function testConstructorRejectsBlankCorrelationIdAndAcceptsValidValue(): void
    {
        $actor = new AuthenticatedActor(id: 'usr_4', type: ActorType::Human, scopes: []);

        $valid = new HttpRequestContext(actor: $actor, session: null, correlationId: 'corr-123');
        self::assertSame('corr-123', $valid->correlationId);
        self::assertNull($valid->session);
        self::assertSame('', $valid->csrfToken());

        foreach (['', '   '] as $blank) {
            try {
                new HttpRequestContext(actor: $actor, session: null, correlationId: $blank);
                self::fail('Expected UserException for blank correlation ID.');
            } catch (UserException $e) {
                self::assertSame('HTTP request correlation ID must not be empty.', $e->getMessage());
            }
        }

        // Exact 191-byte boundary succeeds
        $maxValid = str_repeat('c', HttpRequestContext::MAX_CORRELATION_ID_LENGTH);
        $maxCtx = new HttpRequestContext(actor: $actor, session: null, correlationId: $maxValid);
        self::assertSame($maxValid, $maxCtx->correlationId);

        // > 191 bytes, control characters, and invalid UTF-8 are rejected both directly and via fromRequest()
        $psr17 = new Psr17Factory();
        foreach ([
            str_repeat('c', HttpRequestContext::MAX_CORRELATION_ID_LENGTH + 1),
            "corr\nid",
            "corr\x00id",
            "corr\x7Fid",
            "corr-\xFF\xFE",
        ] as $invalidCorrelationId) {
            try {
                new HttpRequestContext(actor: $actor, session: null, correlationId: $invalidCorrelationId);
                self::fail('Expected UserException for invalid correlation ID.');
            } catch (UserException $e) {
                self::assertStringContainsString('191', $e->getMessage());
            }

            $request = $psr17->createServerRequest('GET', '/portal')
                ->withAttribute(BearerAuthMiddleware::ACTOR_ATTRIBUTE, $actor)
                ->withAttribute(HttpRequestContext::CORRELATION_ID_ATTRIBUTE, $invalidCorrelationId);
            try {
                HttpRequestContext::fromRequest($request);
                self::fail('Expected UserException from fromRequest() for invalid correlation ID.');
            } catch (UserException $e) {
                self::assertStringContainsString('191', $e->getMessage());
            }
        }
    }
}
