<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\ContextInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Auth\RememberMe\RememberMeCookieGrant;
use Componenta\Auth\RememberMe\RememberMeCredential;
use Componenta\Auth\RememberMe\RememberMeManagerInterface;
use Componenta\Auth\RememberMe\RememberMePresentedCredential;
use Componenta\Auth\RememberMe\RememberMeRotation;
use Componenta\Auth\RememberMe\RememberMeRotationState;
use Componenta\Auth\RememberMe\RememberMeStrategy;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class StrategyCompensationTest extends TestCase
{
    public function testUnsupportedPayloadAndUnknownGrantAllowAnotherStrategy(): void
    {
        $unknown = RememberMeCredential::generate();
        $remember = $this->createMock(RememberMeManagerInterface::class);
        $remember->expects(self::once())->method('rotate')->with(self::identicalTo($unknown))->willReturn(null);
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::never())->method('revokeAll');
        $strategy = new RememberMeStrategy($remember, $this->createStub(IdentityProviderInterface::class), $sessions);
        $context = $this->createStub(ContextInterface::class);
        $unsupported = new \stdClass();
        $unknownGrant = new RememberMePresentedCredential($unknown);

        self::assertFalse($strategy->supports($unsupported, $context));
        self::assertTrue($strategy->supports($unknownGrant, $context));
        foreach ([$unsupported, $unknownGrant] as $payload) {
            $result = $strategy->attempt($payload, $context);

            self::assertInstanceOf(InvalidCredentials::class, $result->subject);
            self::assertTrue($result->continueOnFailure);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function failures(): iterable
    {
        foreach (['identity lookup', 'identity comparison', 'context lookup',
            'missing state', 'missing identity', 'mismatched identity',
            'successful transfer', 'cleared state', 'cleared state cleanup failure',
            'lookup cleanup failure'] as $mode) {
            yield $mode => [$mode];
        }
    }

    #[DataProvider('failures')]
    public function testRotationHasExactlyOneCompensationOwner(string $mode): void
    {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $previousSession = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd');
        $rotation = new RememberMeRotationState(
            $subject, $previousSession, str_repeat('a', 64), 2,
            new DateTimeImmutable('2030-02-01T00:00:00+00:00'),
        );
        $presented = RememberMeCredential::generate();
        $successor = $presented->successor();
        $remember = $this->createMock(RememberMeManagerInterface::class);
        $remember->expects(self::once())->method('rotate')->with(self::identicalTo($presented))
            ->willReturn(new RememberMeRotation($rotation, $successor));
        $failure = new RuntimeException('Synthetic boundary failure.');
        $cleanupFailure = new RuntimeException('Synthetic cleanup failure.');
        $revoked = false;
        $remember->expects(self::once())->method('revokeRotation')->with(self::identicalTo($rotation))
            ->willReturnCallback(static function () use ($mode, $cleanupFailure, &$revoked): void {
                $revoked = true;
                if (str_ends_with($mode, 'cleanup failure')) {
                    throw $cleanupFailure;
                }
            });

        $uuid = match ($mode) {
            'identity comparison' => $this->createMock(UuidInterface::class),
            'mismatched identity' => $previousSession,
            default => $subject,
        };
        if ($mode === 'identity comparison') {
            $uuid->expects(self::once())->method('equals')->with($subject)->willThrowException($failure);
        }
        $identity = new readonly class($uuid) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };

        $identities = $this->createStub(IdentityProviderInterface::class);
        if (in_array($mode, ['identity lookup', 'lookup cleanup failure'], true)) {
            $identities->method('findByUuid')->willThrowException($failure);
        } else {
            $identities->method('findByUuid')->willReturn($mode === 'missing identity' ? null : $identity);
        }

        $state = new CredentialTransportState();
        if (str_starts_with($mode, 'cleared state')) {
            $state->clear($this->createStub(PayloadStorageInterface::class));
        }
        $context = $this->createMock(ContextInterface::class);
        $lookups = in_array($mode, ['identity lookup', 'lookup cleanup failure', 'identity comparison', 'missing identity', 'mismatched identity'], true) ? self::never() : self::once();
        $lookup = $context->expects($lookups)->method('getAttribute')->with(CredentialTransportState::class);
        if ($mode === 'context lookup') {
            $lookup->willThrowException($failure);
        } else {
            $lookup->willReturn($mode === 'missing state' ? null : $state);
        }

        $strategy = new RememberMeStrategy($remember, $identities, $this->createStub(AuthSessionManagerInterface::class));
        $result = null;
        $observed = null;
        try {
            $result = $strategy->attempt(new RememberMePresentedCredential($presented), $context);
        } catch (RuntimeException|\LogicException $exception) {
            $observed = $exception;
        }

        if ($mode === 'successful transfer') {
            self::assertNull($observed);
            self::assertSame($identity, $result?->subject);
            self::assertSame($rotation, $result?->state);
            self::assertInstanceOf(RememberMeCookieGrant::class, $result?->transportPayload);
            self::assertSame($successor, $result->transportPayload->credential);
            self::assertSame($rotation->expiresAt, $result->transportPayload->expiresAt);
            self::assertSame(['remember_me'], $result->evidence->methods);
            self::assertSame(['persistent_grant'], $result->evidence->capabilities);
            self::assertFalse($revoked);
            $state->discardQueued();
        } elseif (in_array($mode, ['missing identity', 'mismatched identity'], true)) {
            self::assertNull($observed);
            self::assertInstanceOf(InvalidCredentials::class, $result?->subject);
            self::assertTrue($result->continueOnFailure);
        } elseif ($mode === 'cleared state') {
            self::assertNull($observed);
        } elseif (str_ends_with($mode, 'cleanup failure')) {
            self::assertSame($cleanupFailure, $observed);
        } elseif ($mode === 'missing state') {
            self::assertInstanceOf(\LogicException::class, $observed);
            self::assertSame('Remember-me rotation requires CredentialTransportState.', $observed->getMessage());
        } else {
            self::assertSame($failure, $observed);
        }

        self::assertTrue($revoked);
        $state->discardQueued();
    }
}
