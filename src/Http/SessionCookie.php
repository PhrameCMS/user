<?php

declare(strict_types=1);

namespace PhrameCms\User\Http;

use PhrameCms\User\Exception\UserException;
use SensitiveParameter;

final readonly class SessionCookie
{
    public const string DEFAULT_NAME = 'phrame_session';
    public const string DEFAULT_PATH = '/';
    public const string DEFAULT_SAME_SITE = 'Lax';

    /** @var list<string> */
    private const array ALLOWED_SAME_SITE = ['Lax', 'Strict', 'None'];

    /**
     * @throws UserException
     */
    public static function buildSetCookieHeader(
        string $name,
        #[SensitiveParameter]
        string $value,
        int $maxAgeSeconds,
        string $path = self::DEFAULT_PATH,
        bool $secure = true,
        string $sameSite = self::DEFAULT_SAME_SITE,
    ): string {
        self::assertValidName($name);
        self::assertValidValue($value);
        self::assertValidPath($path);
        self::assertValidSameSite($sameSite, $secure);

        if ($maxAgeSeconds < 0) {
            throw new UserException('Cookie Max-Age must be a non-negative integer.');
        }

        $header = sprintf(
            '%s=%s; Max-Age=%d; HttpOnly; SameSite=%s; Path=%s',
            $name,
            $value,
            $maxAgeSeconds,
            $sameSite,
            $path,
        );

        return $secure ? $header . '; Secure' : $header;
    }

    /**
     * @throws UserException
     */
    public static function clearCookieHeader(
        string $name = self::DEFAULT_NAME,
        string $path = self::DEFAULT_PATH,
        bool $secure = true,
        string $sameSite = self::DEFAULT_SAME_SITE,
    ): string {
        self::assertValidName($name);
        self::assertValidPath($path);
        self::assertValidSameSite($sameSite, $secure);

        $header = sprintf(
            '%s=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; SameSite=%s; Path=%s',
            $name,
            $sameSite,
            $path,
        );

        return $secure ? $header . '; Secure' : $header;
    }

    /**
     * @throws UserException
     */
    private static function assertValidName(string $name): void
    {
        if (preg_match('/\A[A-Za-z0-9!#$%&\'*+\-.^_`|~]+\z/', $name) !== 1) {
            throw new UserException('Invalid session cookie name.');
        }
    }

    /**
     * @throws UserException
     */
    private static function assertValidValue(#[SensitiveParameter] string $value): void
    {
        if (preg_match('/\A[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]+\z/', $value) !== 1) {
            throw new UserException('Invalid session cookie value.');
        }
    }

    /**
     * @throws UserException
     */
    private static function assertValidPath(string $path): void
    {
        if (preg_match('/\A\/[^\x00-\x1F\x7F;]*\z/', $path) !== 1) {
            throw new UserException('Invalid session cookie path.');
        }
    }

    /**
     * @throws UserException
     */
    private static function assertValidSameSite(string $sameSite, bool $secure): void
    {
        if (!in_array($sameSite, self::ALLOWED_SAME_SITE, true)) {
            throw new UserException('Invalid session cookie SameSite attribute.');
        }

        if ($sameSite === 'None' && !$secure) {
            throw new UserException('SameSite=None session cookies require the Secure attribute.');
        }
    }
}
