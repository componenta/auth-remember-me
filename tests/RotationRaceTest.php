<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\RememberMe\DatabaseRememberMeManager;
use Componenta\Auth\RememberMe\RememberMeCompromise;
use Componenta\Auth\RememberMe\RememberMeRotation;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\UuidFactory;
use Cycle\Database\Config\SQLiteDriverConfig;
use Cycle\Database\Database;
use Cycle\Database\Driver\SQLite\SQLiteDriver;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;

final class RotationRaceTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function outcomes(): iterable
    {
        yield 'live competing rotation' => ['live'];
        yield 'competing rotation expires before retry' => ['expired'];
        yield 'logout removes the grant before compromise deletion' => ['logout'];
    }

    #[DataProvider('outcomes')]
    public function testCompromiseRequiresSuccessfulInvalidationOfALiveGrant(string $mode): void
    {
        [$database, $driver, $clock] = self::database();
        $manager = new DatabaseRememberMeManager($database, $clock);
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $session = $uuids->generate();
        $grant = $manager->create($subject, $session, ttlSeconds: 30);
        $unrelated = $manager->create($subject, $session);
        $driver->beforeUpdate = static function () use ($manager, $grant, $clock, $driver, $mode): void {
            self::assertInstanceOf(RememberMeRotation::class, $manager->rotate($grant->credential));
            if ($mode === 'expired') {
                $clock->advance('+30 seconds');
            }
            if ($mode === 'logout') {
                $driver->beforeDelete = static fn() => $manager->revokeCredential($grant->credential);
            }
        };

        $result = $manager->rotate($grant->credential);

        self::assertNull($driver->beforeUpdate);
        self::assertNull($driver->beforeDelete);
        if ($mode === 'live') {
            self::assertInstanceOf(RememberMeCompromise::class, $result);
            self::assertTrue($result->subjectId->equals($subject));
        } else {
            self::assertNull($result);
        }
        self::assertSame($mode === 'expired' ? 2 : 1, $database->select()->from('auth_remember_me_grants')->count());
        self::assertInstanceOf(RememberMeRotation::class, $manager->rotate($unrelated->credential));
    }

    /** @return iterable<string, array{string, bool}> */
    public static function replayDelays(): iterable
    {
        yield 'still live' => ['+29999999 microseconds', true];
        yield 'at expiry' => ['+30 seconds', false];
        yield 'past expiry' => ['+31 seconds', false];
    }

    #[DataProvider('replayDelays')]
    public function testReplayOnlyReportsCompromiseIfTheGrantIsLiveAtDeletion(string $delay, bool $live): void
    {
        [$database, $driver, $clock] = self::database();
        $manager = new DatabaseRememberMeManager($database, $clock);
        $ids = new UuidFactory();
        $subject = $ids->generate();
        $grant = $manager->create($subject, $ids->generate(), ttlSeconds: 30);
        $rotation = $manager->rotate($grant->credential);
        self::assertInstanceOf(RememberMeRotation::class, $rotation);
        $driver->beforeDelete = static fn() => $clock->advance($delay);

        $result = $manager->rotate($grant->credential);

        if ($live) {
            self::assertInstanceOf(RememberMeCompromise::class, $result);
            self::assertTrue($result->subjectId->equals($subject));
        } else {
            self::assertNull($result);
        }
        $clock->freeze('2030-01-01T00:00:29Z');
        self::assertNull($manager->rotate($rotation->successorCredential));
    }

    public function testClockFailureAfterDeletingALiveGrantCannotHideConfirmedReplay(): void
    {
        [$database, $driver, $clock] = self::database();
        $manager = new DatabaseRememberMeManager($database, $clock);
        $ids = new UuidFactory();
        $subject = $ids->generate();
        $grant = $manager->create($subject, $ids->generate());
        $rotation = $manager->rotate($grant->credential);
        self::assertInstanceOf(RememberMeRotation::class, $rotation);
        $operationClock = new RotationClock($clock);
        $driver->beforeDelete = $operationClock->fail(...);

        $result = (new DatabaseRememberMeManager($database, $operationClock))->rotate($grant->credential);

        self::assertInstanceOf(RememberMeCompromise::class, $result);
        self::assertTrue($subject->equals($result->subjectId));
        self::assertNull($manager->rotate($rotation->successorCredential));
    }

    public function testClockFailureAfterSuccessfulRotationCancelsOnlyItsGeneration(): void
    {
        [$database, $driver, $clock] = self::database();
        $writer = new DatabaseRememberMeManager($database, $clock);
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $session = $uuids->generate();
        $grant = $writer->create($subject, $session);
        $other = $writer->create($subject, $session);
        $operationClock = new RotationClock($clock);
        $driver->afterUpdate = $operationClock->fail(...);
        $observed = null;
        try {
            (new DatabaseRememberMeManager($database, $operationClock))->rotate($grant->credential);
        } catch (\RuntimeException $exception) {
            $observed = $exception;
        }
        self::assertSame($operationClock->failure, $observed);
        self::assertNull($driver->afterUpdate);
        self::assertSame(1, $database->select()->from('auth_remember_me_grants')->count());
        self::assertNull($writer->rotate($grant->credential));
        self::assertInstanceOf(RememberMeRotation::class, $writer->rotate($other->credential));
    }

    public function testRotationCannotRestoreGrantRemovedByConcurrentLogout(): void
    {
        [$database, $driver, $clock] = self::database();
        $manager = new DatabaseRememberMeManager($database, $clock);
        $ids = new UuidFactory();
        $session = $ids->generate();
        $grant = $manager->create($ids->generate(), $session);
        $driver->beforeUpdate = static fn () => $manager->revokeForSession($session);

        self::assertNull($manager->rotate($grant->credential));
        self::assertNull($driver->beforeUpdate);
        self::assertSame(0, $database->select()->from('auth_remember_me_grants')->count());
    }

    /** @return array{Database, RememberRotationRaceDriver, FrozenClock} */
    private static function database(): array
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $driver = RememberRotationRaceDriver::create(new SQLiteDriverConfig());
        $database = new Database('remember-race', '', $driver);
        $schema = file_get_contents(dirname(__DIR__) . '/resources/schema/sqlite.sql');
        self::assertIsString($schema);
        foreach (array_filter(array_map('trim', explode(';', $schema))) as $sql) {
            $database->execute($sql);
        }
        return [$database, $driver, new FrozenClock('2030-01-01T00:00:00Z', 'UTC')];
    }
}

final class RotationClock implements ClockInterface
{
    public readonly \RuntimeException $failure;
    private bool $failed = false;

    public function __construct(private readonly FrozenClock $clock)
    {
        $this->failure = new \RuntimeException('Synthetic clock failure.');
    }

    public function fail(): void
    {
        $this->failed = true;
    }

    #[\Override]
    public function now(): \DateTimeImmutable
    {
        return $this->failed ? throw $this->failure : $this->clock->now();
    }
}

/** Deterministic statement interleaving; not native DB lock contention. */
final class RememberRotationRaceDriver extends SQLiteDriver
{
    public ?\Closure $beforeUpdate = null;
    public ?\Closure $beforeDelete = null;
    public ?\Closure $afterUpdate = null;

    /** @param array<array-key, mixed> $parameters */
    #[\Override]
    public function execute(string $query, array $parameters = []): int
    {
        $update = str_starts_with(ltrim($query), 'UPDATE');
        $delete = str_starts_with(ltrim($query), 'DELETE');
        if ($update) {
            $action = $this->beforeUpdate;
            $this->beforeUpdate = null;
            $action?->__invoke();
        }
        if ($delete) {
            $action = $this->beforeDelete;
            $this->beforeDelete = null;
            $action?->__invoke();
        }
        $affected = parent::execute($query, $parameters);
        if ($update) {
            $action = $this->afterUpdate;
            $this->afterUpdate = null;
            $action?->__invoke();
        }
        return $affected;
    }
}
