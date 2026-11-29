<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe\Tests;

use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\RememberMe\DatabaseRememberMeManager;
use Componenta\Auth\RememberMe\RememberMeCookieGrant;
use Componenta\Auth\RememberMe\RememberMeCookieTransport;
use Componenta\Auth\RememberMe\RememberMeGrant;
use Componenta\Auth\RememberMe\RememberMeGrantPublisher;
use Componenta\Auth\RememberMe\RememberMeManagerInterface;
use Componenta\Auth\RememberMe\RememberMeRotation;
use Componenta\Auth\RememberMe\Tests\Support\SqliteDatabaseFixture;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\Uuid;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

final class RememberMeGrantPublisherTest extends TestCase
{
    public function testNewGrantFollowsPendingRestorationForTheSameCurrentSession(): void
    {
        [$remember, $transport] = self::services();
        $old = self::grant($remember, 3600);
        $rotation = $remember->rotate($old->credential);
        self::assertInstanceOf(RememberMeRotation::class, $rotation);
        $state = new CredentialTransportState();
        $state->onDiscard(static function () use ($remember, $rotation): void {
            $remember->revokeRotation($rotation->state);
        });
        $state->queue($transport, new RememberMeCookieGrant(
            $rotation->successorCredential,
            $rotation->state->expiresAt,
        ));
        $grant = self::grant($remember, 600);
        $request = self::request($state);
        $response = new Response(204);

        $pending = (new RememberMeGrantPublisher($remember, $transport))
            ->publish($request, $response, $grant);
        $published = $state->apply($request, $pending);

        self::assertStringStartsWith(
            '__Host-auth_remember=' . $grant->credential->toString() . ';',
            $published->getHeaderLine('Set-Cookie'),
        );
        self::assertContains('Max-Age=600', explode('; ', $published->getHeaderLine('Set-Cookie')));
        self::assertCount(1, $published->getHeader('Set-Cookie'));
        self::assertSame('no-store', $published->getHeaderLine('Cache-Control'));
        self::assertSame($response, $pending);
        $accepted = $remember->rotate($grant->credential);
        self::assertInstanceOf(RememberMeRotation::class, $accepted);
        self::assertTrue($accepted->state->previousSessionId->equals($grant->sessionId));
    }

    public function testGrantWithoutTransportStateIsPublishedImmediately(): void
    {
        [$remember, $transport] = self::services();
        $grant = self::grant($remember, 600);

        $response = (new RememberMeGrantPublisher($remember, $transport))->publish(
            self::request(), new Response(204), $grant,
        );

        self::assertStringStartsWith(
            '__Host-auth_remember=' . $grant->credential->toString() . ';',
            $response->getHeaderLine('Set-Cookie'),
        );
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
        self::assertInstanceOf(RememberMeRotation::class, $remember->rotate($grant->credential));
    }

    /** @return iterable<string, array{bool, string}> */
    public static function publicationFailures(): iterable
    {
        foreach ([false, true] as $deferred) {
            foreach (['read-cookie-fields', 'write-cookie-field', 'cache-header'] as $stage) {
                yield ($deferred ? 'deferred ' : 'immediate ') . $stage => [$deferred, $stage];
            }
        }
    }

    #[DataProvider('publicationFailures')]
    public function testFailedPublicationRevokesTheUnpublishedGrant(bool $deferred, string $stage): void
    {
        [$remember, $transport] = self::services();
        $grant = self::grant($remember, 600);
        $failure = new RuntimeException('Publication failed.');
        $response = $this->createStub(ResponseInterface::class);
        if ($stage === 'read-cookie-fields') {
            $response->method('getHeader')->willThrowException($failure);
        } else {
            $response->method('getHeader')->willReturn([]);
            $response->method('withHeader')->willReturnCallback(
                static function (string $name, mixed $value) use ($stage, $failure, $response): ResponseInterface {
                    if ($name === ($stage === 'write-cookie-field' ? 'Set-Cookie' : 'Cache-Control')) {
                        throw $failure;
                    }
                    return $response;
                },
            );
        }
        $state = $deferred ? new CredentialTransportState() : null;
        $request = self::request($state);
        $publisher = new RememberMeGrantPublisher($remember, $transport);

        try {
            if ($state !== null) {
                $pending = $publisher->publish($request, $response, $grant);
                self::assertSame($response, $pending);
                $state->apply($request, $pending);
            } else {
                $publisher->publish($request, $response, $grant);
            }
            self::fail('A failed publication must not succeed.');
        } catch (RuntimeException $observed) {
            if ($stage === 'cache-header') {
                self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $observed);
                self::assertSame('Could not apply authentication response headers.', $observed->getMessage());
                self::assertNull($observed->getPrevious());
            } else {
                self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $observed);
                self::assertSame('Could not publish authentication cookie.', $observed->getMessage());
                self::assertNull($observed->getPrevious());
            }
        }
        self::assertNull($remember->rotate($grant->credential));
    }

    /** @return iterable<string, array{bool}> */
    public static function clearOrder(): iterable
    {
        yield 'cleared before publication' => [true];
        yield 'cleared after queueing' => [false];
    }

    #[DataProvider('clearOrder')]
    public function testTerminalClearRemovesAndRevokesTheUnpublishedGrant(bool $clearFirst): void
    {
        [$remember, $transport] = self::services();
        $grant = self::grant($remember, 600);
        $state = new CredentialTransportState();
        $request = self::request($state);
        if ($clearFirst) {
            $state->clear($transport);
        }

        $pending = (new RememberMeGrantPublisher($remember, $transport))
            ->publish($request, new Response(204), $grant);
        if (!$clearFirst) {
            $state->clear($transport);
        }
        $response = $state->apply($request, $pending);

        self::assertNull($remember->rotate($grant->credential));
        self::assertStringStartsWith('__Host-auth_remember=;', $response->getHeaderLine('Set-Cookie'));
        self::assertContains('Max-Age=0', explode('; ', $response->getHeaderLine('Set-Cookie')));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testDiscardingAnOutdatedPublicationDoesNotRevokeItsSuccessor(): void
    {
        [$remember, $transport] = self::services();
        $grant = self::grant($remember, 600);
        $state = new CredentialTransportState();
        $request = self::request($state);
        $pending = (new RememberMeGrantPublisher($remember, $transport))
            ->publish($request, new Response(204), $grant);

        $rotation = $remember->rotate($grant->credential);
        self::assertInstanceOf(RememberMeRotation::class, $rotation);
        $state->discardQueued(terminal: true);

        self::assertSame('', $state->apply($request, $pending)->getHeaderLine('Set-Cookie'));
        self::assertInstanceOf(RememberMeRotation::class, $remember->rotate($rotation->successorCredential));
    }

    public function testOwnerDiscardRevokesTheUnpublishedGrant(): void
    {
        [$remember, $transport] = self::services();
        $grant = self::grant($remember, 600);
        $state = new CredentialTransportState();
        $request = self::request($state);

        $pending = (new RememberMeGrantPublisher($remember, $transport))
            ->publish($request, new Response(204), $grant);
        $state->discardQueued();

        self::assertNull($remember->rotate($grant->credential));
        self::assertSame('', $state->apply($request, $pending)->getHeaderLine('Set-Cookie'));
    }

    public function testSynchronousDiscardFailureIsNotCompensatedTwice(): void
    {
        [$databaseRemember, $transport] = self::services();
        $grant = self::grant($databaseRemember, 600);
        $remember = $this->createMock(RememberMeManagerInterface::class);
        $failure = new RuntimeException('Compensation failed.');
        $remember->expects(self::once())->method('revokeGrant')
            ->with($grant)->willThrowException($failure);
        $state = new CredentialTransportState();
        $state->clear($transport);

        $this->expectExceptionObject($failure);

        (new RememberMeGrantPublisher($remember, $transport))->publish(
            self::request($state), new Response(204), $grant,
        );
    }

    public function testFailedTransportStateLookupRevokesTheUnpublishedGrant(): void
    {
        [$remember, $transport] = self::services();
        $grant = self::grant($remember, 600);
        $request = $this->createMock(ServerRequestInterface::class);
        $failure = new RuntimeException('Request attribute lookup failed.');
        $request->expects(self::once())->method('getAttribute')
            ->with(CredentialTransportState::class)->willThrowException($failure);

        $this->expectExceptionObject($failure);
        try {
            (new RememberMeGrantPublisher($remember, $transport))->publish(
                $request, new Response(204), $grant,
            );
        } finally {
            self::assertNull($remember->rotate($grant->credential));
        }
    }

    /** @return array{DatabaseRememberMeManager, RememberMeCookieTransport} */
    private static function services(): array
    {
        if (!extension_loaded('pdo_sqlite')) {
            self::markTestSkipped('pdo_sqlite is required.');
        }
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');

        return [
            new DatabaseRememberMeManager(SqliteDatabaseFixture::create(), $clock),
            new RememberMeCookieTransport($clock),
        ];
    }

    private static function grant(RememberMeManagerInterface $remember, int $ttl): RememberMeGrant
    {
        return $remember->create(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
            $ttl,
        );
    }

    private static function request(?CredentialTransportState $state = null): ServerRequestInterface
    {
        $request = new ServerRequest('POST', 'https://example.test/remember');

        return $state === null ? $request : $request->withAttribute(CredentialTransportState::class, $state);
    }
}
