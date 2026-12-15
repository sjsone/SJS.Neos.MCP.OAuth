<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Tests\Unit\Service;

use League\OAuth2\Server\Exception\OAuthServerException;
use PHPUnit\Framework\TestCase;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\OAuthScope;
use SJS\Neos\MCP\OAuth\Service\ScopeService;

final class ScopeServiceTest extends TestCase
{
    /** @dataProvider registrationScopes */
    public function testRegistrationScopeResolution(mixed $input, array $expected): void
    {
        self::assertSame($expected, (new ScopeService())->resolveRegistrationScopes($input, $this->settings()));
    }

    public static function registrationScopes(): array
    {
        $access = OAuthScope::MCPAccess->value;
        return [
            'omitted' => [null, [$access]],
            'explicit empty' => ['', []],
            'whitespace only' => [" \t ", []],
            'space separated' => [" $access\t$access ", [$access]],
            'array' => [[$access, $access], [$access]],
        ];
    }

    public function testAuthorizationUsesDefaultsForOmittedOrEmptyScope(): void
    {
        $service = new ScopeService();
        foreach ([null, ''] as $scope) {
            self::assertSame([OAuthScope::MCPAccess->value], $service->resolveAuthorizationScopes($scope, $this->settings()));
        }
    }

    /** @dataProvider invalidScopes */
    public function testInvalidScopesProduceAnOAuthError(mixed $scope): void
    {
        $this->expectException(OAuthServerException::class);
        (new ScopeService())->resolveRegistrationScopes($scope, $this->settings());
    }

    public static function invalidScopes(): array
    {
        return [['mcp/read'], ['neos/admin'], [123], [[false]], [[['nested']]]];
    }

    public function testConfiguredEmptyDefaultsArePreserved(): void
    {
        $settings = $this->settings();
        $settings['defaultScopes'] = [];
        self::assertSame([], (new ScopeService())->resolveRegistrationScopes(null, $settings));
    }

    public function testScopeFormattingUsesTheOAuthWireFormat(): void
    {
        self::assertSame('one two', (new ScopeService())->formatScopes(['one', 'two']));
    }

    private function settings(): array
    {
        return [
            'scopes' => [OAuthScope::MCPAccess->value => 'Access MCP as this account'],
            'defaultScopes' => [OAuthScope::MCPAccess->value],
        ];
    }
}
