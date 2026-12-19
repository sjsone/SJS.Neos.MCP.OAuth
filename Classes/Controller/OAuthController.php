<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Controller;

use GuzzleHttp\Psr7\Response as Psr7Response;
use League\OAuth2\Server\Exception\OAuthServerException;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Mvc\Controller\ActionController;
use Neos\Flow\Persistence\PersistenceManagerInterface;
use Neos\Party\Domain\Repository\PartyRepository;
use Neos\Flow\Security\Context as SecurityContext;
use Neos\Flow\Security\SessionDataContainer;
use SJS\Neos\MCP\OAuth\Domain\Model\Client;
use SJS\Neos\MCP\OAuth\Domain\Repository\ClientRepository;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\LeagueUser;
use SJS\Neos\MCP\OAuth\Service\OAuthServerService;
use SJS\Neos\MCP\OAuth\Service\ScopeService;

class OAuthController extends ActionController
{
    #[Flow\Inject]
    protected OAuthServerService $oauthServerService;

    #[Flow\Inject]
    protected ScopeService $scopeService;

    #[Flow\Inject]
    protected SecurityContext $securityContext;

    #[Flow\Inject]
    protected PersistenceManagerInterface $persistenceManager;

    #[Flow\Inject]
    protected PartyRepository $partyRepository;

    #[Flow\Inject]
    protected ClientRepository $clientRepository;

    /** @var array<string> */
    protected $supportedMediaTypes = ['application/json', 'text/html'];

    #[Flow\SkipCsrfProtection]
    public function tokenAction(): string
    {
        $psrRequest = $this->request->getHttpRequest();
        $psrResponse = new Psr7Response();

        try {
            $serverName = $this->oauthServerService->detectServerNameFromRequest($psrRequest);
            $server = $this->oauthServerService->getAuthorizationServer($serverName);
            $response = $server->respondToAccessTokenRequest($psrRequest, $psrResponse);

            $this->response->setStatusCode($response->getStatusCode());
            foreach ($response->getHeaders() as $name => $values) {
                foreach ($values as $value) {
                    $this->response->setHttpHeader($name, $value);
                }
            }
            $this->response->setHttpHeader('Cache-Control', 'no-store');
            $this->response->setHttpHeader('Pragma', 'no-cache');

            return (string) $response->getBody();
        } catch (OAuthServerException $e) {
            $response = $e->generateHttpResponse($psrResponse);
            $this->response->setStatusCode($response->getStatusCode());
            return (string) $response->getBody();
        }
    }

    #[Flow\Session(autoStart: true)]
    public function authorizeAction(): void
    {
        $psrRequest = $this->request->getHttpRequest();
        $serverName = $this->oauthServerService->detectServerNameFromRequest($psrRequest);
        $settings = $this->oauthServerService->getSettingsForServer($serverName);

        try {
            $this->autoRegisterClientIfMissing($psrRequest, $serverName, $settings);
            $server = $this->oauthServerService->getAuthorizationServer($serverName);
            $authRequest = $server->validateAuthorizationRequest($psrRequest);

            $account = $this->getAuthenticatedAccountFromSession();

            if ($account === null) {
                // Resume this OAuth request after login, replacing any older backend request.
                $this->securityContext->setInterceptedRequest($this->request);
                $this->redirectToUri('/neos/login');
            }

            $this->attachPartyToClient($authRequest, $account);

            $userEntity = new LeagueUser($account->getAccountIdentifier());
            $authRequest->setUser($userEntity);
            $authRequest->setAuthorizationApproved(true);

            $response = $server->completeAuthorizationRequest($authRequest, new Psr7Response());
            // Explicitly persist the auth code because Flow treats GET requests as read-only.
            $this->persistenceManager->persistAll();
            $this->redirectToUri((string) $response->getHeaderLine('Location'));
        } catch (OAuthServerException $e) {
            $redirectUri = $e->getRedirectUri();
            if ($redirectUri !== null) {
                $this->redirectToUri($redirectUri . '?error=' . $e->getErrorType() . '&message=' . urlencode($e->getMessage()));
            }
            $this->throwStatus(400, $e->getMessage());
        }
    }

    /**
     * RFC 7591 dynamic client registration.
     */
    #[Flow\SkipCsrfProtection]
    public function registerAction(): string
    {
        $psrRequest = $this->request->getHttpRequest();
        $serverName = $this->oauthServerService->detectServerNameFromRequest($psrRequest);
        $settings = $this->oauthServerService->getSettingsForServer($serverName);

        if (!($settings['enableAutomaticClientRegistration'] ?? false)) {
            $this->response->setStatusCode(400);
            $this->response->setContentType('application/json');
            return \json_encode([
                'error' => 'invalid_request',
                'error_description' => 'Automatic client registration is not enabled on this server.',
            ]);
        }

        $body = (string) $psrRequest->getBody();
        $data = \json_decode($body, true);
        if (!\is_array($data)) {
            $this->response->setStatusCode(400);
            $this->response->setContentType('application/json');
            return \json_encode([
                'error' => 'invalid_request',
                'error_description' => 'Request body must be valid JSON.',
            ]);
        }

        $redirectUris = $data['redirect_uris'] ?? [];
        if (empty($redirectUris)) {
            $this->response->setStatusCode(400);
            $this->response->setContentType('application/json');
            return \json_encode([
                'error' => 'invalid_redirect_uri',
                'error_description' => 'At least one redirect_uri is required.',
            ]);
        }

        $clientName = (string) ($data['client_name'] ?? 'Auto-registered MCP Client');
        $grants = $data['grant_types'] ?? $settings['defaultGrants'] ?? ['authorization_code', 'refresh_token'];
        try {
            $requestedScopes = $this->scopeService->resolveRegistrationScopes($data['scope'] ?? null, $settings);
        } catch (OAuthServerException $exception) {
            $response = $exception->generateHttpResponse(new Psr7Response());
            $this->response->setStatusCode($response->getStatusCode());
            $this->response->setContentType('application/json');
            return (string) $response->getBody();
        }

        $client = new Client();
        $client->setName($clientName);
        $client->setRedirectUris($redirectUris);
        $client->setGrants($grants);
        $client->setScopes($requestedScopes);

        $rawSecret = Client::generateClientSecret();
        $client->setClientSecret($rawSecret);

        $this->clientRepository->add($client);

        $this->response->setStatusCode(201);
        $this->response->setContentType('application/json');
        $this->response->setHttpHeader('Cache-Control', 'no-store');

        return \json_encode([
            'client_id' => $client->getClientId(),
            'client_secret' => $rawSecret,
            'client_name' => $client->getName(),
            'redirect_uris' => $client->getRedirectUris(),
            'grant_types' => $client->getGrants(),
            'scope' => $this->scopeService->formatScopes($client->getScopes()),
            'token_endpoint_auth_method' => 'client_secret_post',
        ]);
    }

    /**
     * RFC 8414 authorization server metadata.
     */
    public function wellKnownAction(): string
    {
        $psrRequest = $this->request->getHttpRequest();
        $serverName = $this->oauthServerService->detectServerNameFromRequest($psrRequest);
        $settings = $this->oauthServerService->getSettingsForServer($serverName);

        $baseUrl = $psrRequest->getUri()->getScheme() . '://' . $psrRequest->getUri()->getAuthority();

        $metadata = [
            'issuer' => $baseUrl,
            'authorization_endpoint' => $baseUrl . '/oauth/' . $serverName . '/authorize',
            'token_endpoint' => $baseUrl . '/oauth/' . $serverName . '/token',
            'scopes_supported' => $this->scopeService->getSupportedScopes($settings),
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'refresh_token', 'client_credentials'],
            'token_endpoint_auth_methods_supported' => ['client_secret_post', 'client_secret_basic'],
            'code_challenge_methods_supported' => ['S256'],
        ];

        if ($settings['enableAutomaticClientRegistration'] ?? false) {
            $metadata['registration_endpoint'] = $baseUrl . '/oauth/' . $serverName . '/register';
        }

        $this->response->setContentType('application/json');
        $this->response->setHttpHeader('Cache-Control', 'public, max-age=3600');

        return \json_encode($metadata, JSON_UNESCAPED_SLASHES);
    }

    public function protectedResourceAction(string $serverName = 'mcp'): string
    {
        if ($this->oauthServerService->getSettingsForServer($serverName) === []) {
            $this->throwStatus(404, 'No OAuth configuration for this MCP server.');
        }

        $metadata = $this->oauthServerService->getProtectedResourceMetadata(
            $this->request->getHttpRequest(),
            $serverName
        );
        $this->response->setContentType('application/json');
        $this->response->setHttpHeader('Cache-Control', 'public, max-age=3600');

        return \json_encode($metadata, JSON_UNESCAPED_SLASHES);
    }

    /**
     * Allow authorization requests to register unknown clients when automatic registration is enabled.
     */
    private function autoRegisterClientIfMissing(
        \Psr\Http\Message\ServerRequestInterface $psrRequest,
        string $serverName,
        array $settings
    ): void {
        if (!($settings['enableAutomaticClientRegistration'] ?? false)) {
            return;
        }

        $params = $psrRequest->getQueryParams();
        $clientId = $params['client_id'] ?? null;
        if ($clientId === null || $clientId === '') {
            return;
        }

        $existing = $this->clientRepository->findOneByClientId($clientId);
        if ($existing !== null) {
            return;
        }

        $redirectUri = $params['redirect_uri'] ?? '';

        $host = $redirectUri !== '' ? parse_url($redirectUri, PHP_URL_HOST) : null;
        $clientName = $host !== null ? "MCP Client ({$host})" : 'Auto-registered MCP Client';

        $client = new Client();
        $client->setClientId($clientId);
        $client->setName($clientName);
        $client->setRedirectUris($redirectUri !== '' ? [$redirectUri] : []);
        $client->setGrants($settings['defaultGrants'] ?? ['authorization_code', 'refresh_token']);
        $client->setScopes($this->scopeService->resolveAuthorizationScopes($params['scope'] ?? null, $settings));

        // Leave the secret empty: this public client authenticates through PKCE.

        $this->clientRepository->add($client);
        $this->persistenceManager->persistAll();
    }

    private function attachPartyToClient(
        \League\OAuth2\Server\RequestTypes\AuthorizationRequest $authRequest,
        \Neos\Flow\Security\Account $account
    ): void {
        $clientEntity = $authRequest->getClient();
        if (!\method_exists($clientEntity, 'getWrappedClient')) {
            return;
        }

        $client = $clientEntity->getWrappedClient();
        if ($client->getParty() !== null) {
            return;
        }

        $party = $this->partyRepository->findOneHavingAccount($account);
        if ($party === null) {
            return;
        }

        $client->setParty($party);
        $this->clientRepository->update($client);
    }

    /**
     * Read session tokens directly because the backend token's request pattern excludes this controller.
     */
    private function getAuthenticatedAccountFromSession(): ?\Neos\Flow\Security\Account
    {
        $sessionDataContainer = $this->objectManager->get(SessionDataContainer::class);
        foreach ($sessionDataContainer->getSecurityTokens() as $token) {
            if ($token->isAuthenticated()) {
                return $token->getAccount();
            }
        }
        return null;
    }
}
