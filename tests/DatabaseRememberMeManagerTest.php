<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\RememberMe\DatabaseRememberMeManager;
use Componenta\Auth\RememberMe\RememberMeCompromise;
use Componenta\Auth\RememberMe\RememberMeGrant;
use Componenta\Auth\RememberMe\RememberMeRotationState;
use Componenta\Auth\RememberMe\RememberMeRotation;
use Componenta\Auth\RememberMe\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidFactory;
use Cycle\Database\DatabaseInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DatabaseRememberMeManagerTest extends TestCase
{
    public function testRejectsAQualifiedTableName(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Remember-me table name is invalid.');

        new DatabaseRememberMeManager($database, $clock, table: 'tenant.grants');
    }

    public function testRotationAndReplayReportSubjectCompromise(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseRememberMeManager(
            $database,
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $sessionA = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abd',
        );
        $sessionB = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abe',
        );
        $grant = $manager->create($subject, $sessionA);
        $rotation = $manager->rotate($grant->credential);

        self::assertInstanceOf(RememberMeRotation::class, $rotation);
        self::assertTrue(
            $manager->bindRotation($rotation->state, $sessionB),
        );

        $compromise = $manager->rotate($grant->credential);

        self::assertInstanceOf(RememberMeCompromise::class, $compromise);
        self::assertTrue($compromise->subjectId->equals($subject));
        self::assertSame(
            0,
            $database->select()->from('auth_remember_me_grants')->count(),
        );
    }

    public function testDatabaseNeverStoresRawCredential(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseRememberMeManager(
            $database,
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $grant = $manager->create(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
        );
        $row = $database->select()
            ->from('auth_remember_me_grants')
            ->run()
            ->fetch();

        self::assertIsArray($row);
        $serialized = json_encode($row, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString(
            $grant->credential->selector(),
            $serialized,
        );
        self::assertStringNotContainsString(
            $grant->credential->validator(),
            $serialized,
        );
        // Existing grants must remain readable after an update to the storage adapter.
        self::assertSame(
            hash('sha256', "componenta-auth-remember-selector-v1\0" . $grant->credential->selector()),
            $row['selector_hash'],
        );
        self::assertSame(
            hash('sha256', "componenta-auth-remember-validator-v1\0"
                . $grant->credential->selector() . "\0" . $grant->credential->validator()),
            $row['verifier_hash'],
        );
    }

    public function testInvalidStoredExpiryCannotAuthorizeRememberMeRotation(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new DatabaseRememberMeManager($database, $clock);
        $grant = $manager->create(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
        );

        foreach (['2030-02-30 00:00:00', '2030-01-01 24:00:00.000000'] as $expiry) {
            $database->update('auth_remember_me_grants')->values(['expires_at' => $expiry])->run();
            try {
                $manager->rotate($grant->credential);
                self::fail('Invalid stored expiry was accepted.');
            } catch (\UnexpectedValueException $exception) {
                self::assertSame('Persisted remember-me timestamp is invalid.', $exception->getMessage());
            }
            self::assertSame(1, $database->select()->from('auth_remember_me_grants')->where('generation', 1)->count());
        }

        $database->update('auth_remember_me_grants')->values(['expires_at' => '2030-01-01 00:05:00.1'])->run();
        $rotation = $manager->rotate($grant->credential);
        self::assertInstanceOf(RememberMeRotation::class, $rotation);
        self::assertSame('2030-01-01 00:05:00.100000', $rotation->state->expiresAt->format('Y-m-d H:i:s.u'));
    }

    public function testGrantCompensationMatchesSubjectSessionBearerAndGeneration(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseRememberMeManager($database, new FrozenClock('2030-01-01T00:00:00Z', 'UTC'));
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $session = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $other = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abe');
        $grant = $manager->create($subject, $session);

        foreach ([
            new RememberMeGrant($other, $session, $grant->credential, $grant->expiresAt),
            new RememberMeGrant($subject, $other, $grant->credential, $grant->expiresAt),
            new RememberMeGrant($subject, $session, $grant->credential->successor(), $grant->expiresAt),
        ] as $mismatched) {
            $manager->revokeGrant($mismatched);
            self::assertSame(1, $database->select()->from('auth_remember_me_grants')->count());
        }

        $rotation = $manager->rotate($grant->credential);
        self::assertInstanceOf(RememberMeRotation::class, $rotation);
        $manager->revokeGrant($grant);
        $manager->revokeRotation(new RememberMeRotationState(
            $other, $rotation->state->previousSessionId, $rotation->state->selectorHash,
            $rotation->state->generation, $rotation->state->expiresAt,
        ));
        self::assertSame(1, $database->select()->from('auth_remember_me_grants')->count());
        self::assertTrue($manager->bindRotation($rotation->state, $other));
        $manager->revokeRotation($rotation->state);
        self::assertSame(0, $database->select()->from('auth_remember_me_grants')->count());

        $fresh = $manager->create($subject, $session);
        $manager->revokeGrant($fresh);
        $manager->revokeGrant($fresh);
        self::assertNull($manager->rotate($fresh->credential));
    }

    public function testCleanupHonorsLimitAndIncludesTheExpiryInstant(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new DatabaseRememberMeManager($database, $clock);
        $ids = new UuidFactory();
        $subject = $ids->generate();
        $session = $ids->generate();
        $manager->create($subject, $session, ttlSeconds: 1);
        $manager->create($subject, $session, ttlSeconds: 2);
        $live = $manager->create($subject, $session, ttlSeconds: 3);

        $clock->advance('+2 seconds');

        self::assertSame(1, $manager->cleanup(1));
        self::assertSame(2, $database->select()->from('auth_remember_me_grants')->count());
        self::assertSame(1, $manager->cleanup());
        self::assertSame(0, $manager->cleanup(10_000));
        self::assertSame(1, $database->select()->from('auth_remember_me_grants')->count());
        self::assertInstanceOf(RememberMeRotation::class, $manager->rotate($live->credential));
    }

    public static function invalidCleanupLimits(): iterable
    {
        yield 'zero' => [0];
        yield 'above maximum' => [10_001];
    }

    #[DataProvider('invalidCleanupLimits')]
    public function testCleanupRejectsOutOfRangeLimits(int $limit): void
    {
        $manager = new DatabaseRememberMeManager(
            $this->createStub(DatabaseInterface::class),
            new FrozenClock('2030-01-01T00:00:00Z', 'UTC'),
        );

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Remember-me cleanup limit is out of bounds.');
        $manager->cleanup($limit);
    }

    public static function invalidTtls(): iterable
    {
        yield 'zero' => [0];
        yield 'above maximum' => [31_536_001];
    }

    #[DataProvider('invalidTtls')]
    public function testCreateRejectsOutOfRangeTtl(int $ttlSeconds): void
    {
        $ids = new UuidFactory();
        $manager = new DatabaseRememberMeManager(
            $this->createStub(DatabaseInterface::class),
            new FrozenClock('2030-01-01T00:00:00Z', 'UTC'),
        );

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Remember-me TTL is out of bounds.');
        $manager->create($ids->generate(), $ids->generate(), $ttlSeconds);
    }

    public static function supportedLifetimes(): iterable
    {
        yield 'default' => [null, 2_592_000];
        yield 'shortest' => [1, 1];
        yield 'longest' => [31_536_000, 31_536_000];
    }

    #[DataProvider('supportedLifetimes')]
    public function testGrantsExpireAtTheirDeclaredDeadline(?int $ttl, int $seconds): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new DatabaseRememberMeManager($database, $clock);
        $ids = new UuidFactory();
        $subject = $ids->generate();
        $session = $ids->generate();
        $grant = $ttl === null ? $manager->create($subject, $session) : $manager->create($subject, $session, $ttl);
        self::assertSame($seconds, $grant->expiresAt->getTimestamp() - $clock->now()->getTimestamp());

        $clock->freeze($grant->expiresAt);

        self::assertNull($manager->rotate($grant->credential));
        self::assertSame(0, $database->select()->from('auth_remember_me_grants')->count());
    }

    public function testDefaultCleanupLeavesTheRemainderForAnotherBatch(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new DatabaseRememberMeManager($database, $clock);
        $ids = new UuidFactory();
        $subject = $ids->generate()->toString();
        $session = $ids->generate()->toString();

        for ($index = 1; $index <= 1_001; ++$index) {
            $database->insert('auth_remember_me_grants')->values([
                'selector_hash' => sprintf('%064x', $index),
                'verifier_hash' => str_repeat('a', 64),
                'subject_uuid' => $subject,
                'session_uuid' => $session,
                'generation' => 1,
                'created_at' => '2029-12-31 23:59:59.000000',
                'expires_at' => '2030-01-01 00:00:00.000000',
            ])->run();
        }

        self::assertSame(1_000, $manager->cleanup());
        self::assertSame(1, $database->select()->from('auth_remember_me_grants')->count());
        self::assertSame(1, $manager->cleanup());
    }

    public function testBindingRetryRequiresTheSameSubjectGenerationAndTargetSession(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $manager = new DatabaseRememberMeManager($database, $clock);
        $ids = new UuidFactory();
        $subject = $ids->generate();
        $firstSession = $ids->generate();
        $secondSession = $ids->generate();
        $grant = $manager->create($subject, $firstSession);
        $clock->advance('+1 second');
        $rotation = $manager->rotate($grant->credential);
        self::assertInstanceOf(RememberMeRotation::class, $rotation);
        $state = $rotation->state;
        $row = $database->select()->from('auth_remember_me_grants')->run()->fetch();
        self::assertSame('2030-01-01 00:00:01.000000', $row['created_at']);
        self::assertEquals($grant->expiresAt, $state->expiresAt);
        self::assertTrue($manager->bindRotation($state, $secondSession));
        self::assertTrue($manager->bindRotation($state, $secondSession));
        self::assertFalse($manager->bindRotation($state, $ids->generate()));
        self::assertFalse($manager->bindRotation(new RememberMeRotationState(
            $ids->generate(), $firstSession, $state->selectorHash, $state->generation, $state->expiresAt,
        ), $secondSession));
        self::assertFalse($manager->bindRotation(new RememberMeRotationState(
            $subject, $firstSession, $state->selectorHash, $state->generation + 1, $state->expiresAt,
        ), $secondSession));
        $row = $database->select()->from('auth_remember_me_grants')->run()->fetch();
        self::assertSame($secondSession->toString(), $row['session_uuid']);
    }

    public function testRevocationBySubjectPreservesTheExemptSessionAndOtherSubjects(): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseRememberMeManager($database, new FrozenClock('2030-01-01T00:00:00Z', 'UTC'));
        $ids = new UuidFactory();
        $subject = $ids->generate();
        $otherSubject = $ids->generate();
        $exemptSession = $ids->generate();
        $removed = $manager->create($subject, $ids->generate());
        $exempt = $manager->create($subject, $exemptSession);
        $other = $manager->create($otherSubject, $ids->generate());

        $manager->revokeAllForSubject($subject, $exemptSession);

        self::assertNull($manager->rotate($removed->credential));
        self::assertSame(2, $database->select()->from('auth_remember_me_grants')->count());
        self::assertInstanceOf(RememberMeRotation::class, $manager->rotate($exempt->credential));

        $manager->revokeAllForSubject($subject);

        self::assertSame(0, $database->select()->from('auth_remember_me_grants')->where('subject_uuid', $subject->toString())->count());
        self::assertSame(1, $database->select()->from('auth_remember_me_grants')->count());
        self::assertInstanceOf(RememberMeRotation::class, $manager->rotate($other->credential));
    }

    public static function invalidStoredGenerations(): iterable
    {
        yield 'zero' => [0];
        yield 'would overflow on rotation' => [PHP_INT_MAX];
    }

    #[DataProvider('invalidStoredGenerations')]
    public function testRotationRejectsInvalidStoredGeneration(int $generation): void
    {
        self::requireSqlite();
        $database = SqliteDatabaseFixture::create();
        $manager = new DatabaseRememberMeManager($database, new FrozenClock('2030-01-01T00:00:00Z', 'UTC'));
        $ids = new UuidFactory();
        $grant = $manager->create($ids->generate(), $ids->generate());
        $database->update('auth_remember_me_grants')->values(['generation' => $generation])->run();

        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('Persisted remember-me generation is invalid.');
        $manager->rotate($grant->credential);
    }

    private static function requireSqlite(): void
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
    }
}
