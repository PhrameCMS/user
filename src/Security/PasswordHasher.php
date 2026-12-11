<?php

declare(strict_types=1);

namespace PhrameCms\User\Security;

use PhrameCms\User\Exception\UserException;
use SensitiveParameter;

final readonly class PasswordHasher
{
    public const int MIN_PASSWORD_LENGTH = 8;

    /**
     * @throws UserException
     */
    public static function hash(#[SensitiveParameter] string $plaintextPassword): string
    {
        if (strlen($plaintextPassword) < self::MIN_PASSWORD_LENGTH) {
            throw new UserException(sprintf(
                'Password must be at least %d characters.',
                self::MIN_PASSWORD_LENGTH,
            ));
        }

        return password_hash($plaintextPassword, PASSWORD_ARGON2ID);
    }

    public static function verify(
        #[SensitiveParameter]
        string $plaintextPassword,
        #[SensitiveParameter]
        string $passwordHash,
    ): bool {
        if ($passwordHash === '' || $plaintextPassword === '') {
            return false;
        }

        return password_verify($plaintextPassword, $passwordHash);
    }
}
