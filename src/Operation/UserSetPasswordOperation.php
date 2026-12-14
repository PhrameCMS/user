<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use DateTimeInterface;
use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\OneTimeLoginTokenRepositoryInterface;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\ResourceNotFoundException;
use PhrameCms\User\Model\User;
use PhrameCms\User\Security\ActorAuthorizationResolver;
use PhrameCms\User\Security\PasswordHasher;
use Psr\Clock\ClockInterface;
use SensitiveParameter;

final readonly class UserSetPasswordOperation implements OperationInterface
{
    public const string NAME = 'user.set_password';
    public const int MIN_PASSWORD_LENGTH = PasswordHasher::MIN_PASSWORD_LENGTH;

    private ClockInterface $clock;

    public function __construct(
        private UserRepositoryInterface $users,
        private RoleRepositoryInterface $roles,
        private SessionRepositoryInterface $sessions,
        ?ClockInterface $clock = null,
        private ?OneTimeLoginTokenRepositoryInterface $oneTimeTokens = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
    }

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Set or reset a user account password and optionally revoke existing sessions.',
            inputSchema: [
                'type' => 'object',
                'required' => ['password'],
                'properties' => [
                    'user_id' => OperationSupport::idSchema(),
                    'username' => OperationSupport::labelSchema(),
                    'password' => [
                        'type' => 'string',
                        'minLength' => self::MIN_PASSWORD_LENGTH,
                    ],
                    'revoke_sessions' => [
                        'type' => 'boolean',
                        'default' => true,
                    ],
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['user_id', 'username', 'updated', 'sessions_revoked'],
                'properties' => [
                    'user_id' => ['type' => 'string'],
                    'username' => ['type' => 'string'],
                    'updated' => ['type' => 'boolean'],
                    'password_updated' => ['type' => 'boolean'],
                    'sessions_revoked' => ['type' => 'boolean'],
                    'would_revoke_sessions' => ['type' => 'boolean'],
                ],
                'additionalProperties' => false,
            ],
            requiredPermissions: ['user.write'],
            mutatesState: true,
            supportsDryRun: true,
            supportsProposals: false,
            supportsIdempotencyReplay: false,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    public function execute(#[SensitiveParameter] array $input, ExecutionContext $context): OperationResult
    {
        $rawUserId = OperationSupport::optionalNonEmptyString($input, 'user_id');
        $rawUsername = OperationSupport::optionalNonEmptyString($input, 'username');
        $userId = $rawUserId !== null ? trim($rawUserId) : null;
        $username = $rawUsername !== null ? trim($rawUsername) : null;

        if ($userId === null && $username === null) {
            throw OperationSupport::validationError(
                '/',
                'Either "user_id" or "username" must be provided.',
                'required',
            );
        }

        $rawPassword = $input['password'] ?? null;
        if (!is_string($rawPassword) || strlen($rawPassword) < self::MIN_PASSWORD_LENGTH) {
            throw OperationSupport::validationError(
                '/password',
                sprintf('Password must be a string of at least %d characters.', self::MIN_PASSWORD_LENGTH),
                'minLength',
            );
        }

        $revokeSessions = true;
        if (array_key_exists('revoke_sessions', $input)) {
            if (!is_bool($input['revoke_sessions'])) {
                throw OperationSupport::validationError(
                    '/revoke_sessions',
                    'Field "revoke_sessions" must be a boolean.',
                    'type',
                );
            }
            $revokeSessions = $input['revoke_sessions'];
        }

        $user = $this->resolveUser($userId, $username);

        ActorAuthorizationResolver::assertActorDominatesUser(
            actor: $context->actor,
            targetUser: $user,
            roles: $this->roles,
            users: $this->users,
            operation: self::NAME,
            requiredPermissions: ['user.write'],
        );

        $now = $this->clock->now();
        $hadPassword = $user->passwordHash() !== null && $user->passwordHash() !== '';

        if (!$context->dryRun) {
            $updatedUser = new User(
                id: $user->id,
                username: $user->username,
                email: $user->email,
                active: $user->active,
                roleIds: $user->roleIds,
                createdAt: $user->createdAt,
                updatedAt: $now,
                passwordHash: PasswordHasher::hash($rawPassword),
            );

            $this->users->save($updatedUser);

            if ($revokeSessions) {
                $this->sessions->revokeAllForUser($user->id, $now);
                $this->oneTimeTokens?->revokeAllForUser($user->id, $now);
            }
        }

        $beforeMeta = [
            'user_id' => $user->id,
            'has_password' => $hadPassword,
            'updated_at' => $user->updatedAt->format(DateTimeInterface::ATOM),
        ];
        $afterMeta = [
            'user_id' => $user->id,
            'has_password' => true,
            'updated_at' => $now->format(DateTimeInterface::ATOM),
            'revoke_sessions' => $revokeSessions,
        ];

        $data = [
            'user_id' => $user->id,
            'username' => $user->username,
            'updated' => !$context->dryRun,
            'password_updated' => !$context->dryRun,
            'sessions_revoked' => !$context->dryRun && $revokeSessions,
        ];

        if ($context->dryRun) {
            $data['would_revoke_sessions'] = $revokeSessions;
        }

        return new OperationResult(
            data: $data,
            dryRun: $context->dryRun,
            diff: [
                'before' => ['has_password' => $hadPassword],
                'after' => [
                    'has_password' => true,
                    'password_changed' => true,
                    'revoke_sessions' => $revokeSessions,
                ],
            ],
            target: 'user:' . $user->id,
            beforeHash: OperationSupport::hashPayload($beforeMeta),
            afterHash: OperationSupport::hashPayload($afterMeta),
        );
    }

    private function resolveUser(?string $userId, ?string $username): User
    {
        if ($userId !== null && $username !== null) {
            $byId = $this->users->findById($userId);
            if ($byId === null) {
                throw new ResourceNotFoundException(sprintf('User "%s" was not found.', $userId));
            }

            $byUsername = $this->users->findByUsername($username);
            if ($byUsername === null || $byUsername->id !== $byId->id) {
                throw OperationSupport::validationError(
                    '/username',
                    sprintf('Provided username "%s" does not match user_id "%s".', $username, $userId),
                    'consistency',
                );
            }

            return $byId;
        }

        if ($userId !== null) {
            $user = $this->users->findById($userId);
            if ($user === null) {
                throw new ResourceNotFoundException(sprintf('User "%s" was not found.', $userId));
            }

            return $user;
        }

        $resolvedUsername = (string) $username;
        $user = $this->users->findByUsername($resolvedUsername);
        if ($user === null) {
            throw new ResourceNotFoundException(sprintf('User "%s" was not found.', $resolvedUsername));
        }

        return $user;
    }
}
