<?php

declare(strict_types=1);

namespace Componenta\Auth\RememberMe;

use Componenta\Stdlib\RandomToken;

final readonly class RememberMeCredential implements \JsonSerializable
{
    private const int SELECTOR_BYTES = 16;
    private const int VALIDATOR_BYTES = 32;

    private function __construct(
        #[\SensitiveParameter]
        private string $selector,
        #[\SensitiveParameter]
        private string $validator,
    ) {
        if (
            !RandomToken::matchesBase64Url($this->selector, self::SELECTOR_BYTES)
            || !RandomToken::matchesBase64Url($this->validator, self::VALIDATOR_BYTES)
        ) {
            throw new \InvalidArgumentException(
                'Remember-me credential is invalid.',
            );
        }
    }

    public static function generate(): self
    {
        return new self(
            RandomToken::generateBase64Url(self::SELECTOR_BYTES),
            RandomToken::generateBase64Url(self::VALIDATOR_BYTES),
        );
    }

    public static function fromString(
        #[\SensitiveParameter]
        string $value,
    ): self {
        $parts = explode('.', $value, 2);

        if (count($parts) !== 2) {
            throw new \InvalidArgumentException(
                'Remember-me credential is invalid.',
            );
        }

        return new self($parts[0], $parts[1]);
    }

    public function successor(): self
    {
        return new self(
            $this->selector,
            RandomToken::generateBase64Url(self::VALIDATOR_BYTES),
        );
    }


    public function selector(): string
    {
        return $this->selector;
    }

    public function validator(): string
    {
        return $this->validator;
    }

    public function toString(): string
    {
        return $this->selector . '.' . $this->validator;
    }

    /** @return array{credential: string} */
    public function __debugInfo(): array
    {
        return ['credential' => '[REDACTED]'];
    }

    /** @return array{credential: string} */
    #[\Override]
    public function jsonSerialize(): array
    {
        return $this->__debugInfo();
    }

}
