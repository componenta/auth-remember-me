<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe;

use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use Cycle\Database\DatabaseInterface;
use DateTimeImmutable;
use DateTimeZone;
use Psr\Clock\ClockInterface;

final readonly class DatabaseRememberMeManager implements RememberMeManagerInterface
{
    private const int MAX_TTL = 31_536_000;
    private const int MAX_CLEANUP = 10_000;
    private const string DATE_FORMAT = 'Y-m-d H:i:s.u';

    public function __construct(
        private DatabaseInterface $database,
        private ClockInterface $clock,
        private string $table = 'auth_remember_me_grants',
    ) {
        if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]*\z/D', $this->table) !== 1) {
            throw new \InvalidArgumentException(
                'Remember-me table name is invalid.',
            );
        }
    }

    #[\Override]
    public function create(
        UuidInterface $subjectId,
        UuidInterface $sessionId,
        int $ttlSeconds = 2_592_000,
    ): RememberMeGrant {
        if ($ttlSeconds < 1 || $ttlSeconds > self::MAX_TTL) {
            throw new \InvalidArgumentException(
                'Remember-me TTL is out of bounds.',
            );
        }

        $credential = RememberMeCredential::generate();
        $now = $this->now();
        $expiresAt = $now->modify(sprintf('+%d seconds', $ttlSeconds));

        $this->database->insert($this->table)->values([
            'selector_hash' => self::selectorHash($credential),
            'verifier_hash' => self::verifierHash($credential),
            'subject_uuid' => $subjectId->toString(),
            'session_uuid' => $sessionId->toString(),
            'generation' => 1,
            'created_at' => $this->format($now),
            'expires_at' => $this->format($expiresAt),
        ])->run();

        $grant = new RememberMeGrant($subjectId, $sessionId, $credential, $expiresAt);

        try {
            if ($expiresAt <= $this->now()) {
                throw new \RuntimeException('Remember-me grant expired before issuance completed.');
            }

            return $grant;
        } catch (\Throwable $exception) {
            $this->revokeGrant($grant);
            throw $exception;
        }
    }

    #[\Override]
    public function rotate(
        #[\SensitiveParameter]
        RememberMeCredential $credential,
    ): RememberMeRotation|RememberMeCompromise|null {
        $selectorHash = self::selectorHash($credential);
        $row = $this->row($selectorHash);

        if ($row === null) {
            return null;
        }

        $now = $this->now();
        $formattedNow = $this->format($now);

        if ($this->date(self::stringValue($row, 'expires_at')) <= $now) {
            $this->database->delete($this->table)
                ->where('selector_hash', $selectorHash)
                ->where('expires_at', '<=', $formattedNow)
                ->run();

            return null;
        }

        $presentedVerifier = self::verifierHash($credential);
        $storedVerifier = self::stringValue($row, 'verifier_hash');

        if (!hash_equals($storedVerifier, $presentedVerifier)) {
            return $this->compromise($row, $presentedVerifier);
        }

        $generation = self::intValue($row, 'generation');
        if ($generation < 1 || $generation === PHP_INT_MAX) {
            throw new \UnexpectedValueException('Persisted remember-me generation is invalid.');
        }
        $expiresAt = $this->date(self::stringValue($row, 'expires_at'));
        $state = new RememberMeRotationState(
            subjectId: Uuid::fromString(self::stringValue($row, 'subject_uuid')),
            previousSessionId: Uuid::fromString(self::stringValue($row, 'session_uuid')),
            selectorHash: $selectorHash,
            generation: $generation + 1,
            expiresAt: $expiresAt,
        );
        $successor = $credential->successor();
        $affected = $this->database->update($this->table)
            ->where('selector_hash', $selectorHash)
            ->where('verifier_hash', $presentedVerifier)
            ->where('generation', $generation)
            ->where('subject_uuid', $state->subjectId->toString())
            ->where('session_uuid', $state->previousSessionId->toString())
            ->where('expires_at', self::stringValue($row, 'expires_at'))
            ->where('expires_at', '>', $formattedNow)
            ->values([
                'verifier_hash' => self::verifierHash($successor),
                'generation' => $generation + 1,
                'created_at' => $formattedNow,
            ])
            ->run();

        if ($affected !== 1) {
            $current = $this->row($selectorHash);

            if ($current === null) {
                return null;
            }

            if (
                !hash_equals(
                    self::stringValue($current, 'verifier_hash'),
                    $presentedVerifier,
                )
            ) {
                return $this->compromise($current, $presentedVerifier);
            }

            return null;
        }

        try {
            $completedAt = max($now, $this->now());
        } catch (\Throwable $exception) {
            $this->revokeRotation($state);
            throw $exception;
        }
        if ($expiresAt <= $completedAt) {
            $this->revokeRotation($state);
            return null;
        }

        return new RememberMeRotation($state, $successor);
    }

    #[\Override]
    public function bindRotation(
        RememberMeRotationState $rotation,
        UuidInterface $newSessionId,
    ): bool {
        $now = $this->format($this->now());
        $oldSession = $rotation->previousSessionId->toString();
        $newSession = $newSessionId->toString();
        $affected = $this->database->update($this->table)
            ->where('selector_hash', $rotation->selectorHash)
            ->where('subject_uuid', $rotation->subjectId->toString())
            ->where('session_uuid', $oldSession)
            ->where('generation', $rotation->generation)
            ->where('expires_at', '>', $now)
            ->values([
                'session_uuid' => $newSession,
            ])
            ->run();

        if ($affected === 1) {
            return $rotation->expiresAt > $this->now();
        }

        $row = $this->row($rotation->selectorHash);

        return $row !== null
            && self::intValue($row, 'generation') === $rotation->generation
            && self::stringValue($row, 'subject_uuid')
                === $rotation->subjectId->toString()
            && self::stringValue($row, 'session_uuid') === $newSession
            && $this->date(self::stringValue($row, 'expires_at')) > $this->now();
    }

    #[\Override]
    public function revokeGrant(#[\SensitiveParameter] RememberMeGrant $grant): void
    {
        $this->database->delete($this->table)
            ->where('selector_hash', self::selectorHash($grant->credential))
            ->where('verifier_hash', self::verifierHash($grant->credential))
            ->where('subject_uuid', $grant->subjectId->toString())
            ->where('session_uuid', $grant->sessionId->toString())
            ->where('generation', 1)
            ->run();
    }

    #[\Override]
    public function revokeRotation(RememberMeRotationState $rotation): void
    {
        $this->database->delete($this->table)
            ->where('selector_hash', $rotation->selectorHash)
            ->where('subject_uuid', $rotation->subjectId->toString())
            ->where('generation', $rotation->generation)
            ->run();
    }

    #[\Override]
    public function revokeCredential(
        #[\SensitiveParameter]
        RememberMeCredential $credential,
    ): void {
        $this->database->delete($this->table)
            ->where('selector_hash', self::selectorHash($credential))
            ->run();
    }

    #[\Override]
    public function revokeForSession(UuidInterface $sessionId): void
    {
        $this->database->delete($this->table)
            ->where('session_uuid', $sessionId->toString())
            ->run();
    }

    #[\Override]
    public function revokeAllForSubject(
        UuidInterface $subjectId,
        ?UuidInterface $exceptSessionId = null,
    ): void {
        $query = $this->database->delete($this->table)
            ->where('subject_uuid', $subjectId->toString());

        if ($exceptSessionId !== null) {
            $query->where('session_uuid', '!=', $exceptSessionId->toString());
        }

        $query->run();
    }

    #[\Override]
    public function cleanup(int $limit = 1000): int
    {
        if ($limit < 1 || $limit > self::MAX_CLEANUP) {
            throw new \InvalidArgumentException(
                'Remember-me cleanup limit is out of bounds.',
            );
        }

        $now = $this->format($this->now());
        $rows = $this->database->select('selector_hash')->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
            ->from($this->table)
            ->where('expires_at', '<=', $now)
            ->limit($limit)
            ->run()
            ->fetchAll();
        $hashes = [];

        foreach ($rows as $row) {
            if (is_array($row) && is_string($row['selector_hash'] ?? null)) {
                $hashes[] = $row['selector_hash'];
            }
        }

        return $hashes === []
            ? 0
            : $this->database->delete($this->table)
                ->where('selector_hash', 'IN', $hashes)
                ->where('expires_at', '<=', $now)
                ->run();
    }

    /** @param array<array-key, mixed> $row */
    private function compromise(
        array $row,
        #[\SensitiveParameter] string $presentedVerifier,
    ): ?RememberMeCompromise {
        $selectorHash = self::stringValue($row, 'selector_hash');
        $subject = Uuid::fromString(self::stringValue($row, 'subject_uuid'));
        $now = $this->now();
        if ($this->date(self::stringValue($row, 'expires_at')) <= $now) {
            return null;
        }

        // Report compromise only if this operation actually invalidates a
        // still-live grant with a mismatching verifier. Logout, cleanup or
        // another compromise may already have removed it.
        $affected = $this->database->delete($this->table)
            ->where('selector_hash', $selectorHash)
            ->where('subject_uuid', $subject->toString())
            ->where('verifier_hash', '!=', $presentedVerifier)
            ->where('expires_at', '>', $this->format($now))
            ->run();

        return $affected === 1 ? new RememberMeCompromise($subject) : null;
    }

    /** @return array<array-key, mixed>|null */
    private function row(string $selectorHash): ?array
    {
        $row = $this->database->select()->withDriver(
                $this->database->getDriver(DatabaseInterface::WRITE),
                $this->database->getPrefix(),
            )
            ->from($this->table)
            ->where('selector_hash', $selectorHash)
            ->run()
            ->fetch();

        return is_array($row) ? $row : null;
    }

    private static function selectorHash(
        #[\SensitiveParameter]
        RememberMeCredential $credential,
    ): string {
        return hash(
            'sha256',
            "componenta-auth-remember-selector-v1\0" . $credential->selector(),
        );
    }

    private static function verifierHash(
        #[\SensitiveParameter]
        RememberMeCredential $credential,
    ): string {
        return hash(
            'sha256',
            "componenta-auth-remember-validator-v1\0"
                . $credential->selector()
                . "\0"
                . $credential->validator(),
        );
    }

    private function now(): DateTimeImmutable
    {
        return $this->clock->now()->setTimezone(new DateTimeZone('UTC'));
    }

    private function format(DateTimeImmutable $date): string
    {
        return $date->setTimezone(new DateTimeZone('UTC'))
            ->format(self::DATE_FORMAT);
    }

    private function date(string $value): DateTimeImmutable
    {
        $timezone = new DateTimeZone('UTC');

        foreach (['!Y-m-d H:i:s.u', '!Y-m-d H:i:s'] as $format) {
            $date = DateTimeImmutable::createFromFormat(
                $format,
                $value,
                $timezone,
            );

            if ($date instanceof DateTimeImmutable && DateTimeImmutable::getLastErrors() === false) {
                return $date;
            }
        }

        throw new \UnexpectedValueException(
            'Persisted remember-me timestamp is invalid.',
        );
    }

    /** @param array<array-key, mixed> $row */
    private static function stringValue(array $row, string $key): string
    {
        $value = $row[$key] ?? null;

        if (!is_string($value) && !is_int($value)) {
            throw new \UnexpectedValueException(
                sprintf('Database column "%s" is invalid.', $key),
            );
        }

        return (string) $value;
    }

    /** @param array<array-key, mixed> $row */
    private static function intValue(array $row, string $key): int
    {
        $value = $row[$key] ?? null;

        if (!is_int($value) && !(is_string($value) && ctype_digit($value))) {
            throw new \UnexpectedValueException(
                sprintf('Database column "%s" must be an integer.', $key),
            );
        }

        return (int) $value;
    }
}
