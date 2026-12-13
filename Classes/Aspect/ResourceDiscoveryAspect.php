<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Aspect;

use Neos\Flow\Annotations as Flow;
use Neos\Flow\Aop\JoinPointInterface;
use Psr\Http\Message\ResponseInterface;
use SJS\Flow\MCP\Domain\Server\ServerFactory;
use SJS\Neos\MCP\OAuth\Service\OAuthServerService;

#[Flow\Aspect]
#[Flow\Scope('singleton')]
class ResourceDiscoveryAspect
{
    #[Flow\Inject]
    protected OAuthServerService $oauthServerService;

    #[Flow\Around('method(SJS\Flow\MCP\Controller\MCPController->mcpAction())')]
    public function addAuthenticationChallenge(JoinPointInterface $joinPoint): ResponseInterface|string
    {
        $response = $joinPoint->getAdviceChain()->proceed($joinPoint);
        if (!$response instanceof ResponseInterface || $response->getStatusCode() !== 401) {
            return $response;
        }

        $request = $joinPoint->getProxy()->getControllerContext()->getRequest();
        $serverName = ServerFactory::extractServerNameFromActionRequest($request);
        if ($this->oauthServerService->getSettingsForServer($serverName) === []) {
            return $response;
        }

        $metadata = $this->oauthServerService->getProtectedResourceMetadata($request->getHttpRequest(), $serverName);
        $resource = $metadata['resource'];
        $uri = $request->getHttpRequest()->getUri();
        $metadataUrl = $uri->getScheme() . '://' . $uri->getAuthority()
            . '/.well-known/oauth-protected-resource' . \parse_url($resource, PHP_URL_PATH);
        $challenge = 'Bearer resource_metadata="' . $metadataUrl . '"';
        if ($metadata['scopes_supported'] !== []) {
            $challenge .= ', scope="' . \implode(' ', $metadata['scopes_supported']) . '"';
        }

        return $response->withHeader('WWW-Authenticate', $challenge);
    }
}
