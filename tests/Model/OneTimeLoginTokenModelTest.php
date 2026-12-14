<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Model;

use DateTimeImmutable;
use JsonSerializable;
use PhrameCms\User\Model\IssuedOneTimeLoginToken;
use PhrameCms\User\Model\OneTimeLoginPurpose;
use PhrameCms\User\Model\OneTimeLoginToken;
use PHPUnit\Framework\TestCase;

final class OneTimeLoginTokenModelTest extends TestCase
{
    public function testOneTimeLoginTokenToArrayOmitsSecretsAndSerializesSnakeCaseKeys(): void
    {
        $createdAt = new DateTimeImmutable('2026-11-25T10:00:00+00:00');
        $expiresAt = new DateTimeImmutable('2026-11-25T10:15:00+00:00');
        $consumedAt = new DateTimeImmutable('2026-11-25T10:05:30+00:00');
        $secretHash = hash('sha256', 'raw_one_time_login_secret_for_test');

        $token = new OneTimeLoginToken(
            id: 'otl_1',
            userId: 'usr-1',
            purpose: OneTimeLoginPurpose::PasswordReset,
            expiresAt: $expiresAt,
            consumedAt: $consumedAt,
            createdAt: $createdAt,
            redirectPath: '/admin/account',
            tokenHash: $secretHash,
        );

        self::assertInstanceOf(JsonSerializable::class, $token);
        self::assertSame($secretHash, $token->tokenHash());

        $expected = [
            'id' => 'otl_1',
            'user_id' => 'usr-1',
            'purpose' => 'password_reset',
            'expires_at' => '2026-11-25T10:15:00+00:00',
            'consumed_at' => '2026-11-25T10:05:30+00:00',
            'created_at' => '2026-11-25T10:00:00+00:00',
            'redirect_path' => '/admin/account',
        ];

        $array = $token->toArray();
        self::assertSame($expected, $array);
        self::assertArrayNotHasKey('tokenHash', $array);
        self::assertArrayNotHasKey('token_hash', $array);
        self::assertArrayNotHasKey('plaintextToken', $array);
        self::assertArrayNotHasKey('plaintext_token', $array);

        self::assertSame($expected, $token->jsonSerialize());
        self::assertSame($expected, $token->__debugInfo());

        $encoded = json_encode($token, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($secretHash, $encoded);
        self::assertStringNotContainsString('tokenHash', $encoded);
        self::assertSame($expected, json_decode($encoded, true, flags: JSON_THROW_ON_ERROR));
    }

    public function testOneTimeLoginTokenNullOptionalFieldsAndIssuedWrapper(): void
    {
        $createdAt = new DateTimeImmutable('2026-11-25T12:00:00+00:00');
        $expiresAt = new DateTimeImmutable('2026-11-25T12:15:00+00:00');

        $token = new OneTimeLoginToken(
            id: 'otl_2',
            userId: 'usr-2',
            purpose: OneTimeLoginPurpose::Login,
            expiresAt: $expiresAt,
            consumedAt: null,
            createdAt: $createdAt,
        );

        self::assertNull($token->tokenHash());
        self::assertSame([
            'id' => 'otl_2',
            'user_id' => 'usr-2',
            'purpose' => 'login',
            'expires_at' => '2026-11-25T12:15:00+00:00',
            'consumed_at' => null,
            'created_at' => '2026-11-25T12:00:00+00:00',
            'redirect_path' => null,
        ], $token->toArray());

        $plaintext = str_repeat('b', 64);
        $issued = new IssuedOneTimeLoginToken($token, $plaintext);

        self::assertSame($token, $issued->token);
        self::assertSame($plaintext, $issued->plaintextToken);

        $debugInfo = $issued->__debugInfo();
        self::assertSame($token, $debugInfo['token']);
        self::assertSame('[REDACTED]', $debugInfo['plaintext_token']);
        self::assertArrayNotHasKey('plaintextToken', $debugInfo);

        $printed = print_r($issued, true);
        self::assertStringContainsString('[REDACTED]', $printed);
        self::assertStringNotContainsString($plaintext, $printed);
    }
}
