<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Model;

use DateTimeImmutable;
use DateTimeZone;
use JsonSerializable;
use PhrameCms\Core\Contract\DisplayableInterface;
use PhrameCms\User\Model\User;
use PHPUnit\Framework\TestCase;

final class UserModelTest extends TestCase
{
    public function testToArrayAndJsonSerializationOmitPasswordHashAndSerializeTimestamps(): void
    {
        $createdAt = new DateTimeImmutable('2026-11-23T10:15:30+00:00', new DateTimeZone('UTC'));
        $updatedAt = new DateTimeImmutable('2026-11-23T11:45:00+00:00', new DateTimeZone('UTC'));
        $secretHash = '$argon2id$v=19$m=65536,t=4,p=1$supersecret$hashvalue';

        $user = new User(
            id: 'usr-1',
            username: 'alice',
            email: 'alice@example.com',
            active: true,
            roleIds: ['role-editor', 'role-author'],
            createdAt: $createdAt,
            updatedAt: $updatedAt,
            passwordHash: $secretHash,
        );

        self::assertInstanceOf(JsonSerializable::class, $user);
        self::assertSame($secretHash, $user->passwordHash());

        $expected = [
            'id' => 'usr-1',
            'username' => 'alice',
            'email' => 'alice@example.com',
            'active' => true,
            'role_ids' => ['role-editor', 'role-author'],
            'created_at' => '2026-11-23T10:15:30+00:00',
            'updated_at' => '2026-11-23T11:45:00+00:00',
        ];

        $array = $user->toArray();
        self::assertSame($expected, $array);
        self::assertArrayNotHasKey('passwordHash', $array);
        self::assertArrayNotHasKey('password_hash', $array);

        self::assertSame($expected, $user->jsonSerialize());
        self::assertSame($expected, $user->__debugInfo());

        $encoded = json_encode($user, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($secretHash, $encoded);
        self::assertStringNotContainsString('passwordHash', $encoded);
        self::assertSame($expected, json_decode($encoded, true, flags: JSON_THROW_ON_ERROR));
    }

    public function testPasswordHashDefaultsToNull(): void
    {
        $now = new DateTimeImmutable('2026-11-23T12:00:00+00:00');
        $user = new User(
            id: 'usr-2',
            username: 'bob',
            email: 'bob@example.com',
            active: false,
            roleIds: [],
            createdAt: $now,
            updatedAt: $now,
        );

        self::assertNull($user->passwordHash());
        self::assertFalse($user->toArray()['active']);
        self::assertSame([], $user->toArray()['role_ids']);
    }

    public function testDisplayLabelReturnsTrimmedUsernameOrFallsBackToId(): void
    {
        $now = new DateTimeImmutable('2026-11-23T12:00:00+00:00');

        $named = new User('usr-1', 'alice', 'alice@example.com', true, [], $now, $now);
        self::assertInstanceOf(DisplayableInterface::class, $named);
        self::assertSame('alice', $named->displayLabel());

        $padded = new User('usr-2', '  alice  ', 'alice2@example.com', true, [], $now, $now);
        self::assertSame('alice', $padded->displayLabel());

        $empty = new User('usr-3', '', 'empty@example.com', true, [], $now, $now);
        self::assertSame('usr-3', $empty->displayLabel());

        $whitespace = new User('usr-4', "  \t\n ", 'ws@example.com', true, [], $now, $now);
        self::assertSame('usr-4', $whitespace->displayLabel());
    }

    public function testNormalizeEmailTrimsAndLowercases(): void
    {
        self::assertSame('admin@example.com', User::normalizeEmail('  Admin@Example.COM  '));
        self::assertSame('user+tag@sub.example.org', User::normalizeEmail(" \tUser+Tag@Sub.Example.ORG\n"));
    }
}
