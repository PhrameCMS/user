<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Model;

use DateTimeImmutable;
use JsonSerializable;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Model\AuthenticatedSession;
use PhrameCms\User\Model\IssuedSession;
use PhrameCms\User\Model\UserSession;
use PhrameCms\User\Security\AuthenticatedActor;
use PHPUnit\Framework\TestCase;

final class UserSessionModelTest extends TestCase
{
    public function testUserSessionToArrayOmitsSecretsAndSerializesTimestamps(): void
    {
        $createdAt = new DateTimeImmutable('2026-11-24T08:00:00+00:00');
        $expiresAt = new DateTimeImmutable('2026-11-24T16:00:00+00:00');
        $revokedAt = new DateTimeImmutable('2026-11-24T10:30:00+00:00');
        $lastSeenAt = new DateTimeImmutable('2026-11-24T09:15:45+00:00');
        $secretHash = hash('sha256', 'raw_session_secret_for_test');
        $csrfToken = str_repeat('c', 64);

        $session = new UserSession(
            id: 'sess-1',
            userId: 'usr-1',
            csrfToken: $csrfToken,
            expiresAt: $expiresAt,
            revokedAt: $revokedAt,
            lastSeenAt: $lastSeenAt,
            createdAt: $createdAt,
            tokenHash: $secretHash,
        );

        self::assertInstanceOf(JsonSerializable::class, $session);
        self::assertSame($secretHash, $session->tokenHash());
        self::assertSame($csrfToken, $session->csrfToken);

        $expected = [
            'id' => 'sess-1',
            'user_id' => 'usr-1',
            'expires_at' => '2026-11-24T16:00:00+00:00',
            'revoked_at' => '2026-11-24T10:30:00+00:00',
            'last_seen_at' => '2026-11-24T09:15:45+00:00',
            'created_at' => '2026-11-24T08:00:00+00:00',
        ];

        $array = $session->toArray();
        self::assertSame($expected, $array);
        self::assertArrayNotHasKey('tokenHash', $array);
        self::assertArrayNotHasKey('token_hash', $array);
        self::assertArrayNotHasKey('plaintextToken', $array);
        self::assertArrayNotHasKey('plaintext_token', $array);
        self::assertArrayNotHasKey('csrfToken', $array);
        self::assertArrayNotHasKey('csrf_token', $array);

        self::assertSame($expected, $session->jsonSerialize());
        self::assertSame($expected, $session->__debugInfo());

        $encoded = json_encode($session, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($secretHash, $encoded);
        self::assertStringNotContainsString($csrfToken, $encoded);
        self::assertStringNotContainsString('tokenHash', $encoded);
    }

    public function testUserSessionNullOptionalFieldsAndWrapperDtos(): void
    {
        $createdAt = new DateTimeImmutable('2026-11-24T08:00:00+00:00');
        $expiresAt = new DateTimeImmutable('2026-11-24T16:00:00+00:00');

        $session = new UserSession(
            id: 'sess-2',
            userId: 'usr-2',
            csrfToken: str_repeat('a', 64),
            expiresAt: $expiresAt,
            revokedAt: null,
            lastSeenAt: null,
            createdAt: $createdAt,
        );

        self::assertNull($session->tokenHash());
        self::assertSame([
            'id' => 'sess-2',
            'user_id' => 'usr-2',
            'expires_at' => '2026-11-24T16:00:00+00:00',
            'revoked_at' => null,
            'last_seen_at' => null,
            'created_at' => '2026-11-24T08:00:00+00:00',
        ], $session->toArray());

        $plaintext = str_repeat('f', 64);
        $issued = new IssuedSession($session, $plaintext);
        self::assertSame($session, $issued->session);
        self::assertSame($plaintext, $issued->plaintextToken);
        self::assertSame(['session' => $session->toArray()], $issued->__debugInfo());
        self::assertStringNotContainsString($plaintext, json_encode($issued->__debugInfo(), JSON_THROW_ON_ERROR));

        $actor = new AuthenticatedActor(
            id: 'usr-2',
            type: ActorType::Human,
            sessionId: 'sess-2',
            roleIds: ['role-admin'],
        );
        $authenticated = new AuthenticatedSession($session, $actor);
        self::assertSame($session, $authenticated->session);
        self::assertSame($actor, $authenticated->actor);
    }
}
