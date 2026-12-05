<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe;

use Componenta\Auth\AuthenticationStateInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionGrant;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\Http\SessionCookieTransport;
use Componenta\Auth\Session\Http\SessionCredentialPayload;
use Componenta\Auth\Session\Http\SessionMetadataExtractorInterface;
use Componenta\Auth\Session\RevocationReason;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class RememberMeSessionMiddleware implements MiddlewareInterface
{
    public function __construct(
        private RememberMeManagerInterface $remember,
        private AuthenticatedSessionIssuer $issuer,
        private AuthSessionManagerInterface $sessions,
        private SessionCookieTransport $sessionCookies,
        private SessionMetadataExtractorInterface $metadata,
    ) {}

    #[\Override]
    public function process(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        $rotation = $request->getAttribute(RememberMeRotationState::class);

        if (!$rotation instanceof RememberMeRotationState) {
            return $handler->handle($request);
        }

        $transportState = null;
        try {
            $candidate = $request->getAttribute(CredentialTransportState::class);
            $transportState = $candidate instanceof CredentialTransportState ? $candidate : null;
            $identity = $request->getAttribute(IdentityInterface::class);

            if (
                !$identity instanceof IdentityInterface
                || $transportState === null
                || $transportState->cleared
                || !$identity->uuid->equals($rotation->subjectId)
            ) {
                throw new \LogicException(
                    'Remember-me session issuance requires matching identity and active transport state.',
                );
            }
        } catch (\Throwable $exception) {
            try {
                $this->remember->revokeRotation($rotation);
            } finally {
                $transportState?->discardQueued(terminal: true);
            }

            throw $exception;
        }

        try {
            $grant = $this->issuer->issue(
                $identity,
                RememberMeEvidence::create(),
                $this->metadata->extract($request),
            );
        } catch (\Throwable $exception) {
            try {
                $this->remember->revokeRotation($rotation);
            } finally {
                // Never publish a queued successor even when revocation fails.
                $transportState->discardQueued(terminal: true);
            }

            throw $exception;
        }

        if ($grant instanceof DeniedReasonInterface) {
            try {
                $this->remember->revokeRotation($rotation);
            } finally {
                // Never publish a queued successor even when revocation fails.
                $transportState->discardQueued(terminal: true);
            }

            return $handler->handle($request
                ->withoutAttribute(IdentityInterface::class)
                ->withoutAttribute(AuthSession::class)
                ->withoutAttribute(AuthenticationStateInterface::class)
                ->withoutAttribute(RememberMeRotationState::class)
                ->withAttribute(DeniedReasonInterface::class, $grant));
        }

        try {
            $transportState->onDiscard(
                function () use ($grant): void {
                    $this->sessions->revokeGrant(
                        $grant,
                        RevocationReason::SecurityEvent,
                    );
                },
            );

            // The session manager is an extensibility boundary. A foreign grant
            // must never be bound to the remembered subject.
            if (!$grant->session->subjectId->equals($rotation->subjectId)) {
                throw new \LogicException('Remember-me session grant belongs to another subject.');
            }

            if (
                $this->isTransportCleared($transportState)
                || !$this->remember->bindRotation($rotation, $grant->session->uuid)
                || $this->isTransportCleared($transportState)
                || !$this->sessions->isGrantCurrent($grant)
                || $this->isTransportCleared($transportState)
            ) {
                // The registered callback is the sole owner of session revocation.
                $transportState->discardQueued(terminal: true);

                $request = $request
                    ->withoutAttribute(IdentityInterface::class)
                    ->withoutAttribute(AuthSession::class)
                    ->withoutAttribute(AuthenticationStateInterface::class)
                    ->withoutAttribute(RememberMeRotationState::class)
                    ->withAttribute(
                        DeniedReasonInterface::class,
                        new InvalidCredentials(),
                    );

                return $handler->handle($request);
            }

            $transportState->register($this->sessionCookies);
            $transportState->queue(
                $this->sessionCookies,
                new SessionCredentialPayload($grant->credential),
                validation: function () use ($grant): void {
                    if (!$this->sessions->isGrantCurrent($grant)) {
                        throw new \RuntimeException('Authentication-session grant is no longer current.');
                    }
                },
                validationScope: AuthSessionGrant::class . ':' . $grant->session->uuid->toString(),
            );
            $request = $request
                ->withoutAttribute(AuthenticationStateInterface::class)
                ->withoutAttribute(RememberMeRotationState::class)
                ->withAttribute(
                    AuthenticationStateInterface::class,
                    $grant->session,
                )
                ->withAttribute(AuthSession::class, $grant->session);

            return $handler->handle($request);
        } catch (\Throwable $exception) {
            // A recovering outer handler must not publish a failed restoration.
            $transportState->discardQueued(terminal: true);
            throw $exception;
        }
    }

    /**
     * Manager calls can change the mutable transport state between reads.
     *
     * @phpstan-impure
     */
    private function isTransportCleared(CredentialTransportState $transportState): bool
    {
        return $transportState->cleared;
    }
}
