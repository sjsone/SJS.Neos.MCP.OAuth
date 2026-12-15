<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Service;

use League\OAuth2\Server\Exception\OAuthServerException;
use Neos\Flow\Annotations as Flow;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\OAuthScope;

#[Flow\Scope('singleton')]
class ScopeService
{
    /** @return array<string,string> */
    public function getDefinitions(array $settings): array
    {
        return $settings['scopes'] ?? [];
    }

    /** @return list<string> */
    public function getSupportedScopes(array $settings): array
    {
        return \array_keys($this->getDefinitions($settings));
    }

    /** @return list<string> */
    public function getDefaultScopes(array $settings): array
    {
        return $settings['defaultScopes'] ?? [OAuthScope::MCPAccess->value];
    }

    /**
     * An omitted registration scope uses defaults; an explicit empty scope stays empty.
     * @return list<string>
     */
    public function resolveRegistrationScopes(mixed $scope, array $settings): array
    {
        if ($scope === null) {
            $scope = $this->getDefaultScopes($settings);
        }

        $scopes = $this->parseScopes($scope);
        $unsupported = \array_diff($scopes, $this->getSupportedScopes($settings));
        if ($unsupported !== []) {
            throw OAuthServerException::invalidScope(\reset($unsupported));
        }

        return $scopes;
    }

    /** @return list<string> */
    public function resolveAuthorizationScopes(mixed $scope, array $settings): array
    {
        if ($scope === '') {
            $scope = null;
        }

        return $this->resolveRegistrationScopes($scope, $settings);
    }

    /** @param list<string> $scopes */
    public function formatScopes(array $scopes): string
    {
        return \implode(' ', $scopes);
    }

    /** @return list<string> */
    private function parseScopes(mixed $scope): array
    {
        if (\is_string($scope)) {
            $scope = \preg_split('/\s+/', \trim($scope), -1, PREG_SPLIT_NO_EMPTY);
        }
        if (!\is_array($scope)) {
            throw OAuthServerException::invalidScope('scope');
        }
        foreach ($scope as $identifier) {
            if (!\is_string($identifier)) {
                throw OAuthServerException::invalidScope('scope');
            }
        }

        return \array_values(\array_unique($scope));
    }
}
