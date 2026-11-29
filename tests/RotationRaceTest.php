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

    public function testClockFailureAfterSuccessfulRotationCancelsOnlyItsGeneration(): void
    {
        [$database, $driver, $clock] = self::database();
        $writer = new DatabaseRememberMeManager($database, $clock);
        $uuids = new UuidFactory();
        $subject = $uuids->generate();
        $session = $uuids->generate();
        $grant = $writer->create($subject, $session);
        $other = $writer->create($subject, $session);
        $failure = new \RuntimeException('Synthetic clock failure.');
        $operationClock = new class($clock, $failure) implements ClockInterface {
            public bool $failed = false;
            public function __construct(private FrozenClock $clock, private \RuntimeException $failure) {}
            public function now(): \DateTimeImmutable
            {
                if ($this->failed) {
                    throw $this->failure;
                }
                return $this->clock->now();
            }
        };
        $driver->afterUpdate = static function () use ($operationClock): void {
            $operationClock->failed = true;
        };
        $observed = null;
        try {
            (new DatabaseRememberMeManager($database, $operationClock))->rotate($grant->credential);
        } catch (\RuntimeException $exception) {
            $observed = $exception;
        }
        self::assertSame($failure, $observed);
        self::assertNull($driver->afterUpdate);
        self::assertSame(1, $database->select()->from('auth_remember_me_grants')->count());
        self::assertNull($writer->rotate($grant->credential));
        self::assertInstanceOf(RememberMeRotation::class, $writer->rotate($other->credential));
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

/** Deterministic statement interleaving; not native DB lock contention. */
final class RememberRotationRaceDriver extends SQLiteDriver
{
    public ?\Closure $beforeUpdate = null;
    public ?\Closure $beforeDelete = null;
    public ?\Closure $afterUpdate = null;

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
