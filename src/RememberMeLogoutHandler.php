<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Session\AuthSession;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Logout wrapper for applications that enable remember-me.
 *
 * Persistent grants are revoked before the active-session logout handler runs.
 * Independent revocation paths are attempted even after a failure. An
 * infrastructure failure takes precedence over malformed client input; no
 * partial failure is acknowledged as a successful logout.
 */
final readonly class RememberMeLogoutHandler implements RequestHandlerInterface
{
    public function __construct(
        private RememberMeManagerInterface $remember,
        private RememberMeCookieTransport $transport,
        private RequestHandlerInterface $sessionLogout,
    ) {}

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $failure = null;
        $invalidPayload = null;
        try {
            $state = $request->getAttribute(CredentialTransportState::class);
            if ($state instanceof CredentialTransportState) {
                $state->clear($this->transport);
            }
        } catch (\Throwable $exception) {
            $failure = $exception;
        }

        try {
            $session = $request->getAttribute(AuthSession::class);
            if ($session instanceof AuthSession) {
                $this->remember->revokeForSession($session->uuid);
            }
        } catch (\Throwable $exception) {
            $failure ??= $exception;
        }

        try {
            $payload = $this->transport->extract($request);
            if ($payload instanceof RememberMePresentedCredential) {
                $this->remember->revokeCredential($payload->credential);
            }
        } catch (InvalidPayloadException $exception) {
            $invalidPayload = $exception;
        } catch (\Throwable $exception) {
            $failure ??= $exception;
        }

        // Active-session revocation is independent of persistent-grant
        // revocation. Still attempt it, but never return success on failure.
        try {
            $response = $this->sessionLogout->handle($request);
        } catch (InvalidPayloadException $exception) {
            throw $failure ?? $invalidPayload ?? $exception;
        } catch (\Throwable $exception) {
            throw $failure ?? $exception;
        }

        if ($failure !== null || $invalidPayload !== null) {
            throw $failure ?? $invalidPayload;
        }

        return CredentialResponseHeaders::apply(
            $this->transport->remove($request, $response),
        );
    }
}
