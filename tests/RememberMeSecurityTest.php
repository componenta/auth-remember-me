<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationStateInterface;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\Context;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Auth\RememberMe\RememberMeCompromise;
use Componenta\Auth\RememberMe\RememberMeCredential;
use Componenta\Auth\RememberMe\RememberMeManagerInterface;
use Componenta\Auth\RememberMe\RememberMePresentedCredential;
use Componenta\Auth\RememberMe\RememberMeRotationState;
use Componenta\Auth\RememberMe\RememberMeSessionMiddleware;
use Componenta\Auth\RememberMe\RememberMeStrategy;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionGrant;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\AuthSessionPolicy;
use Componenta\Auth\Session\AuthSessionPolicyProviderInterface;
use Componenta\Auth\Session\Http\SessionCookieTransport;
use Componenta\Auth\Session\Http\SessionMetadataExtractorInterface;
use Componenta\Auth\Session\RevocationReason;
use Componenta\Auth\Session\RotationReason;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use DateTimeImmutable;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class RememberMeSecurityTest extends TestCase
{
    public function testReplayCompromiseRevokesEveryActiveSessionForSubject(): void
    {
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $remember = $this->createStub(RememberMeManagerInterface::class);
        $remember->method('rotate')->willReturn(
            new RememberMeCompromise($subject),
        );
        $identities = $this->createMock(IdentityProviderInterface::class);
        $identities->expects(self::never())->method('findByUuid');
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::once())
            ->method('revokeAll')
            ->with(
                self::callback(
                    static fn(UuidInterface $id): bool =>
                        $id->equals($subject),
                ),
                null,
                RevocationReason::CredentialCompromise,
            );

        $result = (new RememberMeStrategy(
            $remember,
            $identities,
            $sessions,
        ))->attempt(
            new RememberMePresentedCredential(
                RememberMeCredential::generate(),
            ),
            new Context(),
        );

        self::assertInstanceOf(
            \Componenta\Auth\Denied\InvalidCredentials::class,
            $result->subject,
        );
    }

    public function testIssuedSessionHasDiscardCompensationBeforeBinding(): void
    {
        $subject = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
        );
        $sessionId = Uuid::fromString(
            '018f6d5d-3f7a-7a9b-8c2f-123456789abe',
        );
        $identity = new RememberMeIdentityFixture($subject);
        $evidence = new AuthenticationEvidence(
            ['remember_me'],
            ['persistent_grant'],
        );
        $grant = self::grant($subject, $sessionId, $evidence);
        $sessions = new RememberMeSessionManagerFixture($grant);
        $remember = new ThrowingBindRememberMeManagerFixture();
        $provider = $this->createStub(IdentityProviderInterface::class);
        $provider->method('findByUuid')->willReturn($identity);
        $guard = $this->createStub(\Componenta\Auth\AuthenticationGuardInterface::class);
        $guard->method('check')->willReturn(null);
        $issuer = new AuthenticatedSessionIssuer(
            $sessions,
            new FixedRememberMePolicyProviderFixture(
                new AuthSessionPolicy(1800, 28800),
            ),
            new \Componenta\Auth\AuthenticationAdmission($provider, $guard),
        );
        $transportState = new CredentialTransportState();
        $rotation = new RememberMeRotationState(
            subjectId: $subject,
            previousSessionId: Uuid::fromString(
                '018f6d5d-3f7a-7a9b-8c2f-123456789abd',
            ),
            selectorHash: str_repeat('a', 64),
            generation: 2,
            expiresAt: new DateTimeImmutable(
                '2030-01-31T00:00:00+00:00',
            ),
        );
        $request = (new ServerRequest('GET', '/'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(CredentialTransportState::class, $transportState)
            ->withAttribute(RememberMeRotationState::class, $rotation);
        $middleware = new RememberMeSessionMiddleware(
            $remember,
            $issuer,
            $sessions,
            new SessionCookieTransport(),
            new EmptyMetadataExtractorFixture(),
        );

        try {
            $middleware->process($request, new NeverHandlerFixture());
            self::fail('Binding failure must propagate.');
        } catch (\RuntimeException $exception) {
            self::assertSame('bind failed', $exception->getMessage());
        }

        self::assertCount(1, $sessions->revoked);
        self::assertTrue($transportState->empty);
        $transportState->discardQueued();
        self::assertCount(1, $sessions->revoked);
        self::assertSame($grant, $sessions->revoked[0]);
    }

    /** @return iterable<string, array{string}> */
    public static function restorationFailures(): iterable
    {
        yield 'binding refusal' => ['bind-false'];
        yield 'binding exception' => ['bind-throws'];
        yield 'session revocation failure' => ['revoke-failure'];
        yield 'reentrant compensation' => ['late-registration'];
        yield 'downstream failure' => ['downstream'];
        yield 'stale grant after binding' => ['stale'];
        yield 'grant currency check failure' => ['currency-throws'];
        yield 'foreign issued grant' => ['foreign-grant'];
        yield 'terminal cancellation during binding' => ['cleared-during-binding'];
    }

    #[DataProvider('restorationFailures')]
    public function testFailedRestorationCannotLeavePublishableWork(string $mode): void
    {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $sessionId = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abe');
        $identity = new RememberMeIdentityFixture($subject);
        $grant = self::grant(
            $mode === 'foreign-grant' ? Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abf') : $subject,
            $sessionId,
            new AuthenticationEvidence(['remember_me'], ['persistent_grant']),
        );
        $rotation = new RememberMeRotationState(
            $subject,
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
            str_repeat('a', 64), 2, new DateTimeImmutable('2030-01-31T00:00:00+00:00'),
        );
        $failure = new \RuntimeException('Synthetic restoration failure.');
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::once())->method('create')->willReturn($grant);
        $sessions->expects(self::never())->method('revoke');
        $revoke = $sessions->expects(self::once())->method('revokeGrant')
            ->with($grant, RevocationReason::SecurityEvent);
        if ($mode === 'revoke-failure') {
            $revoke->willThrowException($failure);
        }
        $currency = $sessions->expects(in_array($mode, ['downstream', 'stale', 'currency-throws'], true) ? self::once() : self::never())
            ->method('isGrantCurrent')->with($grant);
        if ($mode === 'currency-throws') {
            $currency->willThrowException($failure);
        } else {
            $currency->willReturn($mode === 'downstream');
        }
        $remember = $this->createMock(RememberMeManagerInterface::class);
        $state = new CredentialTransportState();
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('store');
        $storage->expects($mode === 'cleared-during-binding' ? self::once() : self::never())
            ->method('remove')->willReturnCallback(
                static fn(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface => $response,
            );
        $bind = $remember->expects($mode === 'foreign-grant' ? self::never() : self::once())
            ->method('bindRotation')->with($rotation, $sessionId);
        if ($mode === 'bind-throws') {
            $bind->willThrowException($failure);
        } elseif ($mode === 'cleared-during-binding') {
            $bind->willReturnCallback(static function () use ($state, $storage): bool {
                $state->clear($storage);
                return true;
            });
        } else {
            $bind->willReturn(in_array($mode, ['downstream', 'stale', 'currency-throws'], true));
        }
        $remember->expects(self::once())->method('revokeRotation')->with($rotation);

        $provider = $this->createStub(IdentityProviderInterface::class);
        $provider->method('findByUuid')->willReturn($identity);
        $guard = $this->createStub(\Componenta\Auth\AuthenticationGuardInterface::class);
        $guard->method('check')->willReturn(null);
        $issuer = new AuthenticatedSessionIssuer(
            $sessions,
            new FixedRememberMePolicyProviderFixture(new AuthSessionPolicy(1800, 28800)),
            new \Componenta\Auth\AuthenticationAdmission($provider, $guard),
        );
        $state->queue($storage, new \stdClass());
        $lateDiscarded = 0;
        $state->onDiscard(static function () use ($remember, $rotation, $state, $storage, $mode, &$lateDiscarded): void {
            $remember->revokeRotation($rotation);
            if ($mode === 'late-registration') {
                $state->queue($storage, new \stdClass());
                $state->onDiscard(static function () use (&$lateDiscarded): void { ++$lateDiscarded; });
            }
        });

        $request = (new ServerRequest('GET', '/'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthSession::class, $grant->session)
            ->withAttribute(AuthenticationStateInterface::class, $rotation)
            ->withAttribute(CredentialTransportState::class, $state)
            ->withAttribute(RememberMeRotationState::class, $rotation);
        $handler = $this->createMock(RequestHandlerInterface::class);
        $denied = in_array($mode, ['bind-false', 'late-registration', 'stale', 'cleared-during-binding'], true);
        if ($denied) {
            $handler->expects(self::once())->method('handle')->willReturnCallback(
                static function (ServerRequestInterface $request): ResponseInterface {
                    self::assertNull($request->getAttribute(IdentityInterface::class));
                    self::assertNull($request->getAttribute(AuthSession::class));
                    self::assertNull($request->getAttribute(AuthenticationStateInterface::class));
                    self::assertNull($request->getAttribute(RememberMeRotationState::class));
                    self::assertInstanceOf(InvalidCredentials::class, $request->getAttribute(DeniedReasonInterface::class));
                    return new Response(401);
                },
            );
        } elseif ($mode === 'downstream') {
            $handler->expects(self::once())->method('handle')->willThrowException($failure);
        } else {
            $handler->expects(self::never())->method('handle');
        }
        $middleware = new RememberMeSessionMiddleware(
            $remember, $issuer, $sessions, new SessionCookieTransport(), new EmptyMetadataExtractorFixture(),
        );
        $response = null;
        $observed = null;
        try {
            $response = $middleware->process($request, $handler);
        } catch (\RuntimeException|\LogicException $exception) {
            $observed = $exception;
        }

        if ($denied) {
            self::assertNull($observed);
            self::assertSame(401, $response?->getStatusCode());
        } elseif ($mode === 'foreign-grant') {
            self::assertInstanceOf(\LogicException::class, $observed);
            self::assertSame('Remember-me session grant belongs to another subject.', $observed->getMessage());
            self::assertNull($response);
        } else {
            self::assertSame($failure, $observed);
            self::assertNull($response);
        }
        self::assertSame($mode === 'late-registration' ? 1 : 0, $lateDiscarded);
        if ($mode === 'cleared-during-binding') {
            self::assertTrue($state->cleared);
        } else {
            self::assertTrue($state->empty);
        }
        // Simulate an outer error handler returning a response to the owner.
        $published = $state->apply($request, $response ?? new Response(500));
        self::assertFalse($published->hasHeader('Set-Cookie'));
        $state->discardQueued();
    }

    /** @return iterable<string, array{string}> */
    public static function completionOutcomes(): iterable
    {
        yield 'current' => ['current'];
        yield 'stale during downstream processing' => ['stale'];
        yield 'currency lookup fails' => ['failure'];
    }

    #[DataProvider('completionOutcomes')]
    public function testRestorationIsRecheckedBeforeDeferredPublication(string $mode): void
    {
        $subject = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
        $sessionId = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abe');
        $identity = new RememberMeIdentityFixture($subject);
        $grant = self::grant($subject, $sessionId, new AuthenticationEvidence(['remember_me'], ['persistent_grant']));
        $rotation = new RememberMeRotationState(
            $subject,
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
            str_repeat('a', 64), 2, new DateTimeImmutable('2030-01-31T00:00:00+00:00'),
        );
        $failure = new \RuntimeException('Synthetic completion lookup failure.');
        $handled = false;
        $checks = 0;
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::once())->method('create')->willReturn($grant);
        $sessions->expects(self::exactly(2))->method('isGrantCurrent')->with($grant)
            ->willReturnCallback(static function () use (&$checks, &$handled, $failure, $mode): bool {
                if (++$checks === 1) {
                    self::assertFalse($handled);
                    return true;
                }

                self::assertTrue($handled, 'Completion must follow downstream processing.');
                if ($mode === 'failure') {
                    throw $failure;
                }

                return $mode === 'current';
            });
        $sessions->expects($mode === 'current' ? self::never() : self::once())
            ->method('revokeGrant')->with($grant, RevocationReason::SecurityEvent);
        $sessions->expects(self::never())->method('revoke');
        $remember = $this->createMock(RememberMeManagerInterface::class);
        $remember->expects(self::once())->method('bindRotation')->with($rotation, $sessionId)->willReturn(true);
        $remember->expects($mode === 'current' ? self::never() : self::once())->method('revokeRotation')->with($rotation);

        $provider = $this->createStub(IdentityProviderInterface::class);
        $provider->method('findByUuid')->willReturn($identity);
        $guard = $this->createStub(\Componenta\Auth\AuthenticationGuardInterface::class);
        $guard->method('check')->willReturn(null);
        $issuer = new AuthenticatedSessionIssuer(
            $sessions,
            new FixedRememberMePolicyProviderFixture(new AuthSessionPolicy(1800, 28800)),
            new \Componenta\Auth\AuthenticationAdmission($provider, $guard),
        );
        $state = new CredentialTransportState();
        $persistent = $this->createMock(PayloadStorageInterface::class);
        $persistent->expects(self::once())->method('store')->willReturnCallback(
            static fn(ServerRequestInterface $request, ResponseInterface $response): ResponseInterface =>
                $response->withHeader('X-Test-Persistent', 'staged'),
        );
        $state->onDiscard(static function () use ($remember, $rotation): void {
            $remember->revokeRotation($rotation);
        });
        $state->queue($persistent, new \stdClass());
        $request = (new ServerRequest('GET', '/'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthenticationStateInterface::class, $rotation)
            ->withAttribute(CredentialTransportState::class, $state)
            ->withAttribute(RememberMeRotationState::class, $rotation);
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::once())->method('handle')->willReturnCallback(
            static function (ServerRequestInterface $request) use (&$handled, $grant, $identity): ResponseInterface {
                self::assertSame($identity, $request->getAttribute(IdentityInterface::class));
                self::assertSame($grant->session, $request->getAttribute(AuthSession::class));
                $handled = true;

                return new Response(204);
            },
        );
        $middleware = new RememberMeSessionMiddleware(
            $remember, $issuer, $sessions, new SessionCookieTransport(), new EmptyMetadataExtractorFixture(),
        );

        $pending = $middleware->process($request, $handler);
        self::assertTrue($handled);
        self::assertFalse($pending->hasHeader('Set-Cookie'));
        self::assertSame(1, $checks);
        $published = null;
        $observed = null;
        try {
            $published = $state->apply($request, $pending);
        } catch (\RuntimeException $exception) {
            $observed = $exception;
        }

        self::assertTrue($state->empty);
        if ($mode === 'current') {
            self::assertNull($observed);
            self::assertInstanceOf(ResponseInterface::class, $published);
            self::assertSame('staged', $published->getHeaderLine('X-Test-Persistent'));
            self::assertStringStartsWith('__Host-auth_session=' . $grant->credential->toString() . ';', $published->getHeaderLine('Set-Cookie'));
        } else {
            self::assertNull($published);
            self::assertInstanceOf(\RuntimeException::class, $observed);
            if ($mode === 'failure') {
                self::assertSame($failure, $observed);
            } else {
                self::assertSame('Authentication-session grant is no longer current.', $observed->getMessage());
            }
            self::assertFalse($pending->hasHeader('Set-Cookie'));
            self::assertFalse($pending->hasHeader('X-Test-Persistent'));
        }
        $state->discardQueued();
    }

    private static function grant(
        UuidInterface $subjectId,
        UuidInterface $sessionId,
        AuthenticationEvidence $evidence,
    ): AuthSessionGrant {
        $now = new DateTimeImmutable('2030-01-01T00:00:00+00:00');

        return new AuthSessionGrant(
            new AuthSession(
                uuid: $sessionId,
                subjectId: $subjectId,
                evidence: $evidence,
                credentialGeneration: 1,
                authenticatedAt: $now,
                reauthenticatedAt: null,
                lastActiveAt: $now,
                idleExpiresAt: $now->modify('+30 minutes'),
                absoluteExpiresAt: $now->modify('+8 hours'),
            ),
            SessionCredential::fromBytes(str_repeat('s', 32)),
        );
    }
}

final readonly class RememberMeIdentityFixture implements IdentityInterface
{
    public function __construct(public UuidInterface $uuid) {}
}

final class RememberMeSessionManagerFixture implements
    AuthSessionManagerInterface
{
    /** @var list<AuthSessionGrant> */
    public array $revoked = [];

    public function __construct(private AuthSessionGrant $grant) {}

    public function create(
        UuidInterface $subjectId,
        AuthenticationEvidence $evidence,
        AuthSessionPolicy $policy,
        array $metadata = [],
    ): AuthSessionGrant {
        return $this->grant;
    }

    public function resume(SessionCredential $credential): ?AuthSession
    {
        return null;
    }

    public function touch(AuthSession $observed): void {}

    public function rotate(
        AuthSession $observed,
        AuthenticationEvidence $evidence,
        RotationReason $reason,
        ?AuthSessionPolicy $policy = null,
    ): AuthSessionGrant {
        return $this->grant;
    }

    public function revoke(
        UuidInterface $sessionId,
        RevocationReason $reason,
    ): void {
        throw new \LogicException('Restoration must not revoke an entire session.');
    }

    public function revokeGrant(AuthSessionGrant $grant, RevocationReason $reason): void
    {
        $this->revoked[] = $grant;
    }

    public function revokePresentedCredential(
        SessionCredential $credential,
        RevocationReason $reason,
    ): void {}

    public function revokeAll(
        UuidInterface $subjectId,
        ?UuidInterface $exceptSessionId = null,
        RevocationReason $reason = RevocationReason::UserRequested,
    ): void {}

    public function isGrantCurrent(AuthSessionGrant $grant): bool
    {
        return true;
    }
}

final readonly class FixedRememberMePolicyProviderFixture implements
    AuthSessionPolicyProviderInterface
{
    public function __construct(private AuthSessionPolicy $policy) {}

    public function for(
        IdentityInterface $identity,
        AuthenticationEvidence $evidence,
    ): AuthSessionPolicy {
        return $this->policy;
    }
}

final class ThrowingBindRememberMeManagerFixture implements
    RememberMeManagerInterface
{
    public function create(
        UuidInterface $subjectId,
        UuidInterface $sessionId,
        int $ttlSeconds = 2592000,
    ): \Componenta\Auth\RememberMe\RememberMeGrant {
        throw new \LogicException('Not used.');
    }

    public function rotate(
        RememberMeCredential $credential,
    ): \Componenta\Auth\RememberMe\RememberMeRotation|
        RememberMeCompromise|null {
        return null;
    }

    public function bindRotation(
        RememberMeRotationState $rotation,
        UuidInterface $newSessionId,
    ): bool {
        throw new \RuntimeException('bind failed');
    }

    public function revokeGrant(\Componenta\Auth\RememberMe\RememberMeGrant $grant): void
    {
        throw new \LogicException('Unexpected grant compensation.');
    }

    public function revokeRotation(RememberMeRotationState $rotation): void {}

    public function revokeCredential(RememberMeCredential $credential): void {}

    public function revokeForSession(UuidInterface $sessionId): void {}

    public function revokeAllForSubject(
        UuidInterface $subjectId,
        ?UuidInterface $exceptSessionId = null,
    ): void {}

    public function cleanup(int $limit = 1000): int
    {
        return 0;
    }
}

final readonly class EmptyMetadataExtractorFixture implements
    SessionMetadataExtractorInterface
{
    public function extract(ServerRequestInterface $request): array
    {
        return [];
    }
}

final class NeverHandlerFixture implements RequestHandlerInterface
{
    public function handle(
        ServerRequestInterface $request,
    ): ResponseInterface {
        throw new \LogicException('Downstream handler must not run.');
    }
}
