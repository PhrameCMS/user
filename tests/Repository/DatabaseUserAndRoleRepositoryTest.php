<?php

declare(strict_types=1);

namespace PhrameCms\User\Tests\Repository;

use DateTimeImmutable;
use DateTimeZone;
use PhrameCms\Core\Contract\ClientErrorExceptionInterface;
use PhrameCms\Core\Exception\DomainErrorCategory;
use PhrameCms\Database\Driver\InMemoryConnection;
use PhrameCms\Database\Exception\UniqueConstraintViolationException;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\ResourceConflictException;
use PhrameCms\User\Exception\UserException;
use PhrameCms\User\Model\Role;
use PhrameCms\User\Model\User;
use PhrameCms\User\Repository\DatabaseRoleRepository;
use PhrameCms\User\Repository\DatabaseUserRepository;
use PhrameCms\User\Schema\UserSchemaInstaller;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Security\PasswordHasher;
use PHPUnit\Framework\TestCase;

final class DatabaseUserAndRoleRepositoryTest extends TestCase
{
    private InMemoryConnection $connection;
    private DatabaseUserRepository $users;
    private DatabaseRoleRepository $roles;

    protected function setUp(): void
    {
        $this->connection = new InMemoryConnection();
        (new UserSchemaInstaller($this->connection))->install();
        $this->users = new DatabaseUserRepository($this->connection);
        $this->roles = new DatabaseRoleRepository($this->connection);
    }

    public function testUserCreationPersistenceAndPasswordVerification(): void
    {
        $editorRole = new Role('role-editor', 'editor', 'Editor', ['entity.article.write']);
        $this->roles->save($editorRole);

        $now = new DateTimeImmutable('2026-11-23T12:00:00+00:00', new DateTimeZone('UTC'));
        $hash = $this->users->hashPassword('correct-horse-battery-staple');

        $info = password_get_info($hash);
        self::assertSame('argon2id', $info['algoName']);
        self::assertStringNotContainsString('correct-horse-battery-staple', $hash);

        $user = new User(
            id: 'usr-1',
            username: 'alice',
            email: 'alice@example.com',
            active: true,
            roleIds: ['role-editor'],
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $hash,
        );

        $this->users->save($user);

        $loadedById = $this->users->findById('usr-1');
        self::assertNotNull($loadedById);
        self::assertSame('alice', $loadedById->username);
        self::assertSame('alice@example.com', $loadedById->email);
        self::assertTrue($loadedById->active);
        self::assertSame(['role-editor'], $loadedById->roleIds);
        self::assertSame($hash, $loadedById->passwordHash());
        self::assertSame($now->getTimestamp(), $loadedById->createdAt->getTimestamp());

        self::assertTrue($this->users->verifyPassword($loadedById, 'correct-horse-battery-staple'));
        self::assertFalse($this->users->verifyPassword($loadedById, 'wrong-password'));
        self::assertFalse($this->users->verifyPassword($loadedById, ''));

        $loadedByUsername = $this->users->findByUsername('alice');
        self::assertNotNull($loadedByUsername);
        self::assertSame('usr-1', $loadedByUsername->id);

        $loadedByEmail = $this->users->findByEmail('alice@example.com');
        self::assertNotNull($loadedByEmail);
        self::assertSame('usr-1', $loadedByEmail->id);
        self::assertSame(['role-editor'], $loadedByEmail->roleIds);

        self::assertNull($this->users->findById('missing'));
        self::assertNull($this->users->findByUsername('missing'));
        self::assertNull($this->users->findByEmail('missing@example.com'));
    }

    public function testVerifyPasswordReturnsFalseWhenUserHasNoPasswordHash(): void
    {
        $now = new DateTimeImmutable('2026-11-23T12:00:00+00:00');
        $user = new User('usr-nopw', 'nopass', 'nopass@example.com', true, [], $now, $now);
        $this->users->save($user);

        $loaded = $this->users->findById('usr-nopw');
        self::assertNotNull($loaded);
        self::assertNull($loaded->passwordHash());
        self::assertFalse($this->users->verifyPassword($loaded, 'anything'));
    }

    public function testHashPasswordEnforcesMinimumLengthAndVerifiesEdgeCases(): void
    {
        foreach (['', 'short7!'] as $tooShort) {
            try {
                $this->users->hashPassword($tooShort);
                self::fail(sprintf('Expected UserException for short password "%s".', $tooShort));
            } catch (UserException) {
                $this->addToAssertionCount(1);
            }
        }

        $exact8Hash = $this->users->hashPassword('exact8!!');
        self::assertTrue(PasswordHasher::verify('exact8!!', $exact8Hash));
        self::assertFalse(PasswordHasher::verify('exact8!!', ''));
        self::assertFalse(PasswordHasher::verify('', $exact8Hash));
    }

    public function testDuplicateUsernameIsRejectedOnInsertAndUpdate(): void
    {
        $now = new DateTimeImmutable('2026-11-23T12:00:00+00:00');
        $this->users->save(new User('usr-1', 'alice', 'alice@example.com', true, [], $now, $now));
        $this->users->save(new User('usr-2', 'bob', 'bob@example.com', true, [], $now, $now));

        try {
            $this->users->save(new User('usr-3', 'alice', 'alice2@example.com', true, [], $now, $now));
            self::fail('Expected DuplicateUserException on duplicate username insert.');
        } catch (DuplicateUserException) {
            $this->addToAssertionCount(1);
        }

        $this->expectException(DuplicateUserException::class);
        $this->users->save(new User('usr-2', 'alice', 'bob@example.com', true, [], $now, $now));
    }

    public function testEmailNormalizationCaseInsensitiveLookupAndDuplicateRejection(): void
    {
        $now = new DateTimeImmutable('2026-12-08T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->users->save(new User('usr-1', 'admin', '  Admin@Example.COM  ', true, [], $now, $now));
        $this->users->save(new User('usr-2', 'bob', 'bob@example.com', true, [], $now, $now));

        // Stored email is canonical lowercase and trimmed.
        $loaded = $this->users->findById('usr-1');
        self::assertNotNull($loaded);
        self::assertSame('admin@example.com', $loaded->email);

        // Case-insensitive lookup works with mixed case and surrounding whitespace.
        self::assertSame('usr-1', $this->users->findByEmail('admin@example.com')?->id);
        self::assertSame('usr-1', $this->users->findByEmail('Admin@example.com')?->id);
        self::assertSame('usr-1', $this->users->findByEmail('  ADMIN@EXAMPLE.COM  ')?->id);

        // Updating the same user with a different-cased copy of its own email succeeds.
        $this->users->save(new User('usr-1', 'admin', 'ADMIN@Example.com', true, [], $now, $now));
        self::assertSame('admin@example.com', $this->users->findById('usr-1')?->email);

        // Inserting a different user with a case-colliding email fails with DuplicateUserException.
        try {
            $this->users->save(new User('usr-3', 'charlie', 'Admin@example.com', true, [], $now, $now));
            self::fail('Expected DuplicateUserException on case-insensitive duplicate email insert.');
        } catch (DuplicateUserException $e) {
            self::assertStringContainsString('admin@example.com', $e->getMessage());
        }

        // Updating another user to a case-colliding email fails with DuplicateUserException.
        try {
            $this->users->save(new User('usr-2', 'bob', 'ADMIN@example.com', true, [], $now, $now));
            self::fail('Expected DuplicateUserException on case-insensitive duplicate email update.');
        } catch (DuplicateUserException $e) {
            self::assertStringContainsString('admin@example.com', $e->getMessage());
        }

        // Bob's original email remains unchanged after rejected collision.
        self::assertSame('bob@example.com', $this->users->findById('usr-2')?->email);
    }

    public function testUpdateAssignRevokeRoleAndPagination(): void
    {
        // Listing on empty table returns []
        self::assertSame([], $this->users->list());
        self::assertSame([], $this->roles->list());

        $this->roles->save(new Role('role-a', 'alpha', 'Alpha', ['p1']));
        $this->roles->save(new Role('role-b', 'beta', 'Beta', ['p2']));

        $t1 = new DateTimeImmutable('2026-11-23T10:00:00+00:00');
        $t2 = new DateTimeImmutable('2026-11-23T11:00:00+00:00');

        $u1 = new User('usr-1', 'alice', 'alice@example.com', true, ['role-a'], $t1, $t1);
        $u2 = new User('usr-2', 'bob', 'bob@example.com', false, [], $t2, $t2);
        $this->users->save($u1);
        $this->users->save($u2);

        // Idempotent role assignment + revocation
        $this->users->assignRole('usr-1', 'role-a');
        $this->users->assignRole('usr-1', 'role-b');
        $loaded1 = $this->users->findById('usr-1');
        self::assertNotNull($loaded1);
        self::assertSame(['role-a', 'role-b'], $loaded1->roleIds);

        $this->users->revokeRole('usr-1', 'role-a');
        $loaded1AfterRevoke = $this->users->findById('usr-1');
        self::assertNotNull($loaded1AfterRevoke);
        self::assertSame(['role-b'], $loaded1AfterRevoke->roleIds);

        // Update existing user fields
        $updatedU1 = new User('usr-1', 'alice', 'alice-new@example.com', false, ['role-b'], $t1, $t2);
        $this->users->save($updatedU1);
        $reloaded1 = $this->users->findById('usr-1');
        self::assertNotNull($reloaded1);
        self::assertSame('alice-new@example.com', $reloaded1->email);
        self::assertFalse($reloaded1->active);

        // Listing & pagination
        $all = $this->users->list();
        self::assertCount(2, $all);
        self::assertSame('usr-1', $all[0]->id);
        self::assertSame('usr-2', $all[1]->id);

        $page = $this->users->list(limit: 1, offset: 1);
        self::assertCount(1, $page);
        self::assertSame('usr-2', $page[0]->id);
        self::assertFalse($page[0]->active);

        self::assertSame([], $this->users->list(limit: 0));
    }

    public function testUserListRejectsNegativeLimitOrOffset(): void
    {
        $this->expectException(UserException::class);
        $this->users->list(limit: -1);
    }

    public function testUserListRejectsNegativeOffset(): void
    {
        $this->expectException(UserException::class);
        $this->users->list(offset: -1);
    }

    public function testRoleRepositoryCrudPaginationAndDuplicateNameRejection(): void
    {
        $role1 = new Role('role-1', 'editor', 'Content Editor', ['entity.create', 'entity.update']);
        $role2 = new Role('role-2', 'admin', 'Administrator', ['*']);

        $this->roles->save($role1);
        $this->roles->save($role2);

        $loadedById = $this->roles->findById('role-1');
        self::assertNotNull($loadedById);
        self::assertSame('editor', $loadedById->name);
        self::assertSame(['entity.create', 'entity.update'], $loadedById->permissions);

        $loadedByName = $this->roles->findByName('admin');
        self::assertNotNull($loadedByName);
        self::assertSame('role-2', $loadedByName->id);
        self::assertNull($this->roles->findById('missing'));
        self::assertNull($this->roles->findByName('missing'));

        // Update existing role
        $this->roles->save(new Role('role-1', 'editor', 'Senior Editor', ['entity.publish']));
        $updated = $this->roles->findById('role-1');
        self::assertNotNull($updated);
        self::assertSame('Senior Editor', $updated->label);
        self::assertSame(['entity.publish'], $updated->permissions);

        // List ordered by name ASC: admin, editor
        $listed = $this->roles->list();
        self::assertCount(2, $listed);
        self::assertSame('admin', $listed[0]->name);
        self::assertSame('editor', $listed[1]->name);

        $paged = $this->roles->list(limit: 1, offset: 1);
        self::assertCount(1, $paged);
        self::assertSame('editor', $paged[0]->name);
        self::assertSame([], $this->roles->list(limit: 0));

        // Duplicate role name throws UserException
        $this->expectException(UserException::class);
        $this->roles->save(new Role('role-3', 'admin', 'Duplicate Admin'));
    }

    public function testRoleListRejectsNegativeBounds(): void
    {
        $this->expectException(UserException::class);
        $this->roles->list(limit: -1);
    }

    public function testRoleListRejectsNegativeOffset(): void
    {
        $this->expectException(UserException::class);
        $this->roles->list(offset: -1);
    }

    public function testAnonymousRoleDefaultsToEmptyPermissionsAndSupportsExplicitOptInGrants(): void
    {
        // Schema installation must not pre-seed or grant default permissions to role_anonymous
        self::assertNull($this->roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID));
        self::assertNull($this->roles->findByName(AuthenticatedActor::ANONYMOUS_ROLE_NAME));

        $anonymousRole = new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
        );
        self::assertSame([], $anonymousRole->permissions);

        $this->roles->save($anonymousRole);
        $loaded = $this->roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID);
        self::assertNotNull($loaded);
        self::assertSame(AuthenticatedActor::ANONYMOUS_ROLE_NAME, $loaded->name);
        self::assertSame([], $loaded->permissions);

        $this->roles->save(new Role(
            id: AuthenticatedActor::ANONYMOUS_ROLE_ID,
            name: AuthenticatedActor::ANONYMOUS_ROLE_NAME,
            label: 'Anonymous',
            permissions: ['entity.content.article.read_published'],
        ));
        $updated = $this->roles->findById(AuthenticatedActor::ANONYMOUS_ROLE_ID);
        self::assertNotNull($updated);
        self::assertSame(['entity.content.article.read_published'], $updated->permissions);
    }

    public function testRoleDeleteAndCountAssignedUsers(): void
    {
        $now = new DateTimeImmutable('2026-12-07T12:00:00+00:00', new DateTimeZone('UTC'));
        $this->roles->save(new Role('role-temp', 'temp', 'Temp', ['entity.read']));
        self::assertSame(0, $this->roles->countAssignedUsers('role-temp'));

        $this->users->save(new User('usr-1', 'u1', 'u1@example.com', true, ['role-temp'], $now, $now));
        $this->users->save(new User('usr-2', 'u2', 'u2@example.com', false, ['role-temp'], $now, $now));
        self::assertSame(2, $this->roles->countAssignedUsers('role-temp'));

        $this->users->revokeRole('usr-1', 'role-temp');
        $this->users->revokeRole('usr-2', 'role-temp');
        self::assertSame(0, $this->roles->countAssignedUsers('role-temp'));

        $this->roles->delete('role-temp');
        self::assertNull($this->roles->findById('role-temp'));
    }

    public function testRoleSaveMapsDuplicateNameViolationToResourceConflictException(): void
    {
        $this->roles->save(new Role('role-1', 'editor', 'Editor', ['entity.read']));

        try {
            $this->roles->save(new Role('role-2', 'editor', 'Duplicate Editor', ['entity.read']));
            self::fail('Expected ResourceConflictException on duplicate role name insert.');
        } catch (ResourceConflictException $e) {
            self::assertInstanceOf(UserException::class, $e);
            self::assertInstanceOf(ClientErrorExceptionInterface::class, $e);
            self::assertSame(DomainErrorCategory::Conflict, $e->errorCategory());
            self::assertSame(0, $e->getCode());
            self::assertSame('A role with name "editor" already exists.', $e->getMessage());
            self::assertInstanceOf(UniqueConstraintViolationException::class, $e->getPrevious());
        }

        // Updating an existing role to a conflicting name also maps to ResourceConflictException
        $this->roles->save(new Role('role-2', 'author', 'Author', ['entity.read']));

        try {
            $this->roles->save(new Role('role-2', 'editor', 'Author Renamed', ['entity.read']));
            self::fail('Expected ResourceConflictException on duplicate role name update.');
        } catch (ResourceConflictException $e) {
            self::assertSame(DomainErrorCategory::Conflict, $e->errorCategory());
            self::assertInstanceOf(UniqueConstraintViolationException::class, $e->getPrevious());
        }
    }
}
