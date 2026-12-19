<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Tests\Unit\Service;

use Neos\Flow\Configuration\ConfigurationManager;
use PHPUnit\Framework\TestCase;
use SJS\Neos\MCP\OAuth\Service\OAuthServerService;

final class OAuthSettingsTest extends TestCase
{
    /** @dataProvider invalidSettings */
    public function testMalformedSettingsAreRejectedAtTheConfigurationBoundary(mixed $settings): void
    {
        $service = $this->service($settings);
        $this->expectException(\UnexpectedValueException::class);
        $service->getSettingsForServer('mcp');
    }

    public static function invalidSettings(): array
    {
        return [
            'scalar configuration' => ['invalid'],
            'non-string key' => [['encryptionKey' => 42]],
            'non-string access TTL' => [['accessTokenTTL' => 3600]],
            'null refresh TTL' => [['refreshTokenTTL' => null]],
            'non-string auth code TTL' => [['authCodeTTL' => []]],
            'non-boolean registration setting' => [['enableAutomaticClientRegistration' => 'false']],
            'scalar default grants' => [['defaultGrants' => 'authorization_code']],
            'non-string grant' => [['defaultGrants' => [42]]],
            'non-list default scopes' => [['defaultScopes' => ['scope' => 'mcp/access']]],
            'non-string default scope' => [['defaultScopes' => [false]]],
            'scalar scopes' => [['scopes' => 'mcp/access']],
            'non-string scope label' => [['scopes' => ['mcp/access' => []]]],
            'non-string scope name' => [['scopes' => ['Access MCP']]],
        ];
    }

    public function testValidSettingsPreserveDisabledFlagsAndEmptySelections(): void
    {
        $settings = [
            'encryptionKey' => null,
            'accessTokenTTL' => 'PT1H',
            'enableAutomaticClientRegistration' => false,
            'defaultGrants' => [],
            'defaultScopes' => [],
            'scopes' => ['mcp/access' => 'Access MCP'],
        ];
        self::assertSame($settings, $this->service($settings)->getSettingsForServer('mcp'));
        self::assertSame([], $this->service(null)->getSettingsForServer('mcp'));
    }

    private function service(mixed $settings): OAuthServerService
    {
        $manager = $this->createMock(ConfigurationManager::class);
        $manager->expects(self::once())->method('getConfiguration')
            ->with(ConfigurationManager::CONFIGURATION_TYPE_SETTINGS, 'SJS.Flow.MCP.server.mcp.oauth')
            ->willReturn($settings);
        $service = new OAuthServerService();
        (new \ReflectionProperty(OAuthServerService::class, 'configurationManager'))->setValue($service, $manager);
        return $service;
    }
}
