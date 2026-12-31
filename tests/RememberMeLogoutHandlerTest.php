<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\RememberMe\RememberMeCookieGrant;
use Componenta\Auth\RememberMe\RememberMeCookieTransport;
use Componenta\Auth\RememberMe\RememberMeCredential;
use Componenta\Auth\RememberMe\RememberMeGrant;
use Componenta\Auth\RememberMe\RememberMeLogoutHandler;
use Componenta\Auth\RememberMe\RememberMeManagerInterface;
use Componenta\Auth\RememberMe\RememberMeRotation;
use Componenta\Auth\RememberMe\RememberMeCompromise;
use Componenta\Auth\RememberMe\RememberMeRotationState;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\Http\AuthSessionLogoutHandler;
use Componenta\Auth\Session\Http\LogoutRequestGuard;
use Componenta\Auth\Session\Http\SessionCookieTransport;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use DateTimeImmutable;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class RememberMeLogoutHandlerTest extends TestCase
{
    public function testSessionLogoutMustShareTheSameRequestGuard(): void
    {
        $responses = new Psr17Factory();
        $sessionLogout = new AuthSessionLogoutHandler(
            transport: new SessionCookieTransport(),
            sessions: $this->createStub(AuthSessionManagerInterface::class),
            responses: $responses,
        );

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Both logout handlers must share the same request guard.');
        new RememberMeLogoutHandler(
            $this->createStub(RememberMeManagerInterface::class),
            new RememberMeCookieTransport(new FrozenClock('2030-01-01T00:00:00Z', 'UTC')),
            $sessionLogout,
            new LogoutRequestGuard($responses),
        );
    }

    public function testCustomLogoutMustDeclareItsRequestGuard(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('A logout request guard is required when wrapping a custom session logout handler.');
        new RememberMeLogoutHandler(
            $this->createStub(RememberMeManagerInterface::class),
            new RememberMeCookieTransport(new FrozenClock('2030-01-01T00:00:00Z', 'UTC')),
            $this->createStub(RequestHandlerInterface::class),
        );
    }

    public function testLogoutWithoutOriginStopsBeforeAnyRevocation(): void
    {
        $manager = $this->createMock(RememberMeManagerInterface::class);
        $manager->expects(self::never())->method('revokeForSession');
        $manager->expects(self::never())->method('revokeCredential');
        $sessionLogout = $this->createMock(RequestHandlerInterface::class);
        $sessionLogout->expects(self::never())->method('handle');
        $transport = new RememberMeCookieTransport(
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $handler = new RememberMeLogoutHandler(
            $manager,
            $transport,
            $sessionLogout,
            new LogoutRequestGuard(new Psr17Factory()),
        );

        $response = $handler->handle(new ServerRequest('POST', 'https://example.test/logout'));

        self::assertSame(403, $response->getStatusCode());
        self::assertFalse($response->hasHeader('Set-Cookie'));
    }

    public function testLogoutRevokesLinkedGrantAndPresentedCredentialAndClearsCookie(): void
    {
        $session = self::session();
        $credential = RememberMeCredential::generate();
        $manager = new LogoutRememberMeManagerFixture();
        $transport = new RememberMeCookieTransport(
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
        );
        $request = (new ServerRequest('POST', 'https://example.test/logout'))
            ->withHeader('Origin', 'https://example.test')
            ->withAttribute(AuthSession::class, $session)
            ->withCookieParams([
                '__Host-auth_remember' => $credential->toString(),
            ]);
        $sessionLogout = new LogoutSessionHandlerFixture();

        $response = (new RememberMeLogoutHandler(
            $manager,
            $transport,
            $sessionLogout,
            new LogoutRequestGuard(new Psr17Factory()),
        ))->handle($request);

        self::assertCount(1, $manager->revokedSessions);
        self::assertTrue(
            $manager->revokedSessions[0]->equals($session->uuid),
        );
        self::assertCount(1, $manager->revokedCredentials);
        self::assertSame(
            $credential->toString(),
            $manager->revokedCredentials[0]->toString(),
        );
        self::assertSame(1, $sessionLogout->calls);

        $cookie = $response->getHeaderLine('Set-Cookie');
        self::assertStringContainsString(
            '__Host-auth_remember=',
            $cookie,
        );
        self::assertStringContainsString('Max-Age=0', $cookie);
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testLogoutWithoutSessionOrGrantStillClearsTheBrowserCookie(): void
    {
        $manager = $this->createMock(RememberMeManagerInterface::class);
        $manager->expects(self::never())->method('revokeForSession');
        $manager->expects(self::never())->method('revokeCredential');
        $transport = new RememberMeCookieTransport(new FrozenClock('2030-01-01T00:00:00Z', 'UTC'));
        $sessionLogout = $this->createMock(RequestHandlerInterface::class);
        $sessionLogout->expects(self::once())->method('handle')->willReturn(new Response(204));
        $request = (new ServerRequest('POST', 'https://example.test/logout'))
            ->withHeader('Origin', 'https://example.test');
        $handler = new RememberMeLogoutHandler($manager, $transport, $sessionLogout, new LogoutRequestGuard(new Psr17Factory()));

        $response = $handler->handle($request);

        self::assertSame(204, $response->getStatusCode());
        self::assertStringContainsString('Max-Age=0', $response->getHeaderLine('Set-Cookie'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    /** @return iterable<string, array{string}> */
    public static function failures(): iterable
    {
        foreach (['clear', 'linked', 'presented', 'both', 'malformed', 'downstream', 'malformed-and-downstream'] as $mode) {
            yield $mode => [$mode];
        }
    }

    #[DataProvider('failures')]
    public function testLogoutAttemptsPersistentAndActiveRevocationEvenOnFailure(string $mode): void
    {
        $session = self::session();
        $credential = RememberMeCredential::generate();
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $transport = new RememberMeCookieTransport($clock);
        $state = new CredentialTransportState();
        $state->queue($transport, new RememberMeCookieGrant($credential, $clock->now()->modify('+1 hour')));
        $first = new \RuntimeException('Synthetic cancellation failure.');
        $second = new \RuntimeException('Synthetic persistent revocation failure.');
        $third = new \RuntimeException('Synthetic active revocation failure.');
        $discarded = 0;
        $state->onDiscard(static function () use (&$discarded, $mode, $first): void {
            ++$discarded;
            if ($mode === 'clear' || $mode === 'both') {
                throw $first;
            }
        });
        $manager = $this->createMock(RememberMeManagerInterface::class);
        $linked = $manager->expects(self::once())->method('revokeForSession')->with($session->uuid);
        if ($mode === 'linked' || $mode === 'both') {
            $linked->willThrowException($second);
        }
        $malformed = str_starts_with($mode, 'malformed');
        $presented = $manager->expects($malformed ? self::never() : self::once())->method('revokeCredential');
        if (!$malformed) {
            $presented->with(self::callback(
                static fn(RememberMeCredential $value): bool => $value->toString() === $credential->toString(),
            ));
            if ($mode === 'presented') {
                $presented->willThrowException($second);
            }
        }
        $sessionLogout = $this->createMock(RequestHandlerInterface::class);
        $active = $sessionLogout->expects(self::once())->method('handle');
        if ($mode === 'downstream' || $mode === 'malformed-and-downstream') {
            $active->willThrowException($third);
        } else {
            $active->willReturn(new Response(204));
        }

        $request = (new ServerRequest('POST', 'https://example.test/logout'))
            ->withHeader('Origin', 'https://example.test')
            ->withAttribute(AuthSession::class, $session)
            ->withAttribute(CredentialTransportState::class, $state)
            ->withCookieParams([$transport->name => $credential->toString()]);
        if ($malformed) {
            $request = $request->withHeader('Cookie', $transport->name . '=one; ' . $transport->name . '=two');
        }

        $caught = null;
        try {
            (new RememberMeLogoutHandler(
                $manager,
                $transport,
                $sessionLogout,
                new LogoutRequestGuard(new Psr17Factory()),
            ))->handle($request);
        } catch (\Throwable $exception) {
            $caught = $exception;
        }

        self::assertSame(1, $discarded);
        self::assertTrue($state->cleared);
        if ($mode === 'malformed') {
            self::assertInstanceOf(InvalidPayloadException::class, $caught);
            self::assertSame($transport->name, $caught->field);
        } else {
            self::assertSame(match ($mode) {
                'clear', 'both' => $first,
                'linked', 'presented' => $second,
                default => $third,
            }, $caught);
        }
    }

    private static function session(): AuthSession
    {
        $now = new DateTimeImmutable('2030-01-01T00:00:00+00:00');

        return new AuthSession(
            uuid: Uuid::fromString(
                '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
            ),
            subjectId: Uuid::fromString(
                '018f6d5d-3f7a-7a9b-8c2f-123456789abd',
            ),
            evidence: new AuthenticationEvidence(['password']),
            credentialGeneration: 1,
            authenticatedAt: $now,
            reauthenticatedAt: null,
            lastActiveAt: $now,
            idleExpiresAt: $now->modify('+30 minutes'),
            absoluteExpiresAt: $now->modify('+8 hours'),
        );
    }
}

final class LogoutRememberMeManagerFixture implements
    RememberMeManagerInterface
{
    /** @var list<UuidInterface> */
    public array $revokedSessions = [];

    /** @var list<RememberMeCredential> */
    public array $revokedCredentials = [];

    public function create(
        UuidInterface $subjectId,
        UuidInterface $sessionId,
        int $ttlSeconds = 2592000,
    ): RememberMeGrant {
        throw new \LogicException('Not used.');
    }

    public function rotate(
        RememberMeCredential $credential,
    ): RememberMeRotation|RememberMeCompromise|null {
        return null;
    }

    public function bindRotation(
        RememberMeRotationState $rotation,
        UuidInterface $newSessionId,
    ): bool {
        return false;
    }

    public function revokeGrant(RememberMeGrant $grant): void
    {
        throw new \LogicException('Unexpected grant compensation.');
    }

    public function revokeRotation(RememberMeRotationState $rotation): void {}

    public function revokeCredential(RememberMeCredential $credential): void
    {
        $this->revokedCredentials[] = $credential;
    }

    public function revokeForSession(UuidInterface $sessionId): void
    {
        $this->revokedSessions[] = $sessionId;
    }

    public function revokeAllForSubject(
        UuidInterface $subjectId,
        ?UuidInterface $exceptSessionId = null,
    ): void {}

    public function cleanup(int $limit = 1000): int
    {
        return 0;
    }
}

final class LogoutSessionHandlerFixture implements RequestHandlerInterface
{
    public int $calls = 0;

    public function handle(
        ServerRequestInterface $request,
    ): ResponseInterface {
        ++$this->calls;

        return new Response(204);
    }
}
