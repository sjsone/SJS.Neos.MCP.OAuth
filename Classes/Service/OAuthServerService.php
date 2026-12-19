<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Service;

use DateInterval;
use League\OAuth2\Server\AuthorizationServer;
use League\OAuth2\Server\CryptKey;
use League\OAuth2\Server\Grant\AuthCodeGrant;
use League\OAuth2\Server\Grant\ClientCredentialsGrant;
use League\OAuth2\Server\ResourceServer;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Configuration\ConfigurationManager;
use SJS\Neos\MCP\OAuth\Domain\Grant\RefreshTokenGrant;
use SJS\Neos\MCP\OAuth\Domain\Repository\League\AccessTokenRepository;
use SJS\Neos\MCP\OAuth\Domain\Repository\League\AuthCodeRepository;
use SJS\Neos\MCP\OAuth\Domain\Repository\League\ClientRepository;
use SJS\Neos\MCP\OAuth\Domain\Repository\League\RefreshTokenRepository;
use SJS\Neos\MCP\OAuth\Domain\Repository\League\ScopeRepository;

/**
 * @phpstan-type OAuthSettings array{
 *     encryptionKey?: string|null,
 *     accessTokenTTL?: string,
 *     refreshTokenTTL?: string,
 *     authCodeTTL?: string,
 *     enableAutomaticClientRegistration?: bool,
 *     defaultGrants?: list<string>,
 *     defaultScopes?: list<string>,
 *     scopes?: array<string,string>
 * }
 */
#[Flow\Scope('singleton')]
class OAuthServerService
{
    #[Flow\Inject]
    protected ClientRepository $clientRepository;

    #[Flow\Inject]
    protected AccessTokenRepository $accessTokenRepository;

    #[Flow\Inject]
    protected AuthCodeRepository $authCodeRepository;

    #[Flow\Inject]
    protected RefreshTokenRepository $refreshTokenRepository;

    #[Flow\Inject]
    protected ConfigurationManager $configurationManager;

    #[Flow\Inject]
    protected ScopeService $scopeService;

    /** @var array<string,AuthorizationServer> */
    private array $authorizationServers = [];

    /** @var array<string,ResourceServer> */
    private array $resourceServers = [];

    /** @return OAuthSettings */
    public function getSettingsForServer(string $serverName): array
    {
        $settings = $this->configurationManager->getConfiguration(
            ConfigurationManager::CONFIGURATION_TYPE_SETTINGS,
            'SJS.Flow.MCP.server.' . $serverName . '.oauth'
        ) ?? [];
        $this->validateSettings($settings);
        return $settings;
    }

    /** @phpstan-assert OAuthSettings $settings */
    private function validateSettings(mixed $settings): void
    {
        if (!\is_array($settings)) {
            throw new \UnexpectedValueException('The OAuth settings must be an array.');
        }
        if (isset($settings['encryptionKey']) && !\is_string($settings['encryptionKey'])) {
            throw new \UnexpectedValueException('OAuth encryptionKey must be a string or null.');
        }
        foreach (['accessTokenTTL', 'refreshTokenTTL', 'authCodeTTL'] as $name) {
            if (\array_key_exists($name, $settings) && !\is_string($settings[$name])) {
                throw new \UnexpectedValueException("OAuth $name must be a string.");
            }
        }
        if (\array_key_exists('enableAutomaticClientRegistration', $settings) && !\is_bool($settings['enableAutomaticClientRegistration'])) {
            throw new \UnexpectedValueException('OAuth enableAutomaticClientRegistration must be a boolean.');
        }
        foreach (['defaultGrants', 'defaultScopes'] as $name) {
            if (!\array_key_exists($name, $settings)) {
                continue;
            }
            $values = $settings[$name];
            if (!\is_array($values) || !\array_is_list($values)) {
                throw new \UnexpectedValueException("OAuth $name must be a list of strings.");
            }
            foreach ($values as $value) {
                if (!\is_string($value)) {
                    throw new \UnexpectedValueException("OAuth $name must contain only strings.");
                }
            }
        }
        if (\array_key_exists('scopes', $settings)) {
            if (!\is_array($settings['scopes'])) {
                throw new \UnexpectedValueException('OAuth scopes must map string identifiers to string labels.');
            }
            foreach ($settings['scopes'] as $identifier => $label) {
                if (!\is_string($identifier) || !\is_string($label)) {
                    throw new \UnexpectedValueException('OAuth scopes must map string identifiers to string labels.');
                }
            }
        }
    }

    /** @return array{resource: string, authorization_servers: list<string>, bearer_methods_supported: list<string>, scopes_supported: list<string>} */
    public function getProtectedResourceMetadata(\Psr\Http\Message\ServerRequestInterface $request, string $serverName): array
    {
        $settings = $this->getSettingsForServer($serverName);
        $baseUrl = $request->getUri()->getScheme() . '://' . $request->getUri()->getAuthority();
        $resourcePath = '/mcp' . ($serverName === 'mcp' ? '' : '/' . \rawurlencode($serverName));

        return [
            'resource' => $baseUrl . $resourcePath,
            'authorization_servers' => [$baseUrl],
            'bearer_methods_supported' => ['header'],
            'scopes_supported' => $this->scopeService->getDefaultScopes($settings),
        ];
    }

    protected function buildScopeRepository(string $serverName): ScopeRepository
    {
        $settings = $this->getSettingsForServer($serverName);
        $scopeRepository = new ScopeRepository();
        $scopeRepository->setScopeDefinitions($this->scopeService->getDefinitions($settings));
        return $scopeRepository;
    }

    public function getAuthorizationServer(string $serverName = 'mcp'): AuthorizationServer
    {
        if (!isset($this->authorizationServers[$serverName])) {
            $settings = $this->getSettingsForServer($serverName);

            $encryptionKey = $settings['encryptionKey'] ?? null;

            if ($encryptionKey === null || $encryptionKey === '') {
                throw new \RuntimeException(
                    'No encryption key configured for the OAuth2 authorization server. '
                    . 'Generate one with: ./flow oauth:generateEncryptionKey '
                    . 'Then set it in Settings.SJS.Flow.MCP.yaml under '
                    . 'SJS.Flow.MCP.server.mcp.oauth.encryptionKey'
                );
            }

            $keyBytes = \hex2bin($encryptionKey);
            if ($keyBytes === false) {
                throw new \RuntimeException(
                    'The encryption key must be a hex-encoded string. '
                    . 'Generate one with: ./flow oauth:generateEncryptionKey'
                );
            }

            if (\strlen($keyBytes) < 32) {
                throw new \RuntimeException(
                    \sprintf(
                        'The encryption key must be at least 32 bytes (256 bits), got %d bytes (%d hex chars). '
                        . 'Generate a proper key with: ./flow oauth:generateEncryptionKey',
                        \strlen($keyBytes),
                        \strlen($encryptionKey)
                    )
                );
            }

            // League requires a signing key even though LeagueAccessToken emits opaque tokens.
            $privateKey = $this->createEphemeralPrivateKey();

            $server = new AuthorizationServer(
                $this->clientRepository,
                $this->accessTokenRepository,
                $this->buildScopeRepository($serverName),
                $privateKey,
                $encryptionKey
            );
            $server->setDefaultScope($this->scopeService->formatScopes($this->scopeService->getDefaultScopes($settings)));

            $accessTokenTTL = new DateInterval($settings['accessTokenTTL'] ?? 'PT1H');
            $refreshTokenTTL = new DateInterval($settings['refreshTokenTTL'] ?? 'P30D');
            $authCodeTTL = new DateInterval($settings['authCodeTTL'] ?? 'PT10M');

            $authCodeGrant = new AuthCodeGrant(
                $this->authCodeRepository,
                $this->refreshTokenRepository,
                $authCodeTTL
            );
            $authCodeGrant->setRefreshTokenTTL($refreshTokenTTL);

            $server->enableGrantType($authCodeGrant, $accessTokenTTL);

            $refreshTokenGrant = new RefreshTokenGrant($this->refreshTokenRepository);
            $refreshTokenGrant->setRefreshTokenTTL($refreshTokenTTL);

            $server->enableGrantType($refreshTokenGrant, $accessTokenTTL);

            $server->enableGrantType(new ClientCredentialsGrant(), $accessTokenTTL);

            $this->authorizationServers[$serverName] = $server;
        }

        return $this->authorizationServers[$serverName];
    }

    public function getResourceServer(string $serverName = 'mcp'): ResourceServer
    {
        if (!isset($this->resourceServers[$serverName])) {
            // League requires a public key; OpaqueTokenValidator validates tokens via the repository.
            $keyPair = $this->generateEphemeralKeyPair();

            $this->resourceServers[$serverName] = new ResourceServer(
                $this->accessTokenRepository,
                new CryptKey($keyPair['public']),
                new OpaqueTokenValidator($this->accessTokenRepository)
            );
        }

        return $this->resourceServers[$serverName];
    }

    private function createEphemeralPrivateKey(): CryptKey
    {
        $keyPair = $this->generateEphemeralKeyPair();
        return new CryptKey($keyPair['private']);
    }

    /** @return array{private: string, public: string} */
    private function generateEphemeralKeyPair(): array
    {
        $keyResource = \openssl_pkey_new([
            'private_key_type' => \OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 2048,
        ]);

        if ($keyResource === false || !\openssl_pkey_export($keyResource, $privateKeyContents) || !\is_string($privateKeyContents)) {
            throw new \RuntimeException('Could not generate the OAuth server key pair.');
        }
        $keyDetails = \openssl_pkey_get_details($keyResource);
        if ($keyDetails === false || !\is_string($keyDetails['key'] ?? null)) {
            throw new \RuntimeException('Could not read the OAuth server public key.');
        }

        return [
            'private' => $privateKeyContents,
            'public' => $keyDetails['key'],
        ];
    }

    /**
     * Prefer the server query parameter, then the OAuth path, falling back to mcp.
     */
    public function detectServerNameFromRequest(\Psr\Http\Message\ServerRequestInterface $psrRequest): string
    {
        $params = $psrRequest->getQueryParams();
        if (\is_string($params['server'] ?? null) && $params['server'] !== '') {
            return $params['server'];
        }

        $path = $psrRequest->getUri()->getPath();
        if (\preg_match('#/oauth/([^/]+)/#', $path, $matches)) {
            return $matches[1];
        }

        return 'mcp';
    }
}
