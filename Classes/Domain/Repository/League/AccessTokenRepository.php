<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Domain\Repository\League;

use League\OAuth2\Server\Entities\AccessTokenEntityInterface;
use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Security\AccountRepository;
use Neos\Party\Domain\Repository\PartyRepository;
use SJS\Neos\MCP\Domain\Model\ConnectionData;
use SJS\Neos\MCP\Domain\Repository\ConnectionDataRepository;
use SJS\Neos\MCP\OAuth\Domain\Model\AccessToken;
use SJS\Neos\MCP\OAuth\Domain\Repository\AccessTokenRepository as DoctrineAccessTokenRepository;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\LeagueClient;
use SJS\Neos\MCP\OAuth\Domain\ValueObject\LeagueAccessToken;

class AccessTokenRepository implements AccessTokenRepositoryInterface
{
    #[Flow\Inject]
    protected DoctrineAccessTokenRepository $doctrineTokenRepository;

    #[Flow\Inject]
    protected ConnectionDataRepository $connectionDataRepository;

    #[Flow\Inject]
    protected AccountRepository $accountRepository;

    #[Flow\Inject]
    protected PartyRepository $partyRepository;

    /**
     * @param ClientEntityInterface $clientEntity
     * @param ScopeEntityInterface[] $scopes
     * @param mixed $userIdentifier
     */
    public function getNewToken(ClientEntityInterface $clientEntity, array $scopes, $userIdentifier = null): AccessTokenEntityInterface
    {
        $token = new LeagueAccessToken();
        $token->setClient($clientEntity);
        if ($userIdentifier !== null && !\is_string($userIdentifier) && !\is_int($userIdentifier)) {
            throw new \InvalidArgumentException('The user identifier must be a string, integer or null.');
        }
        $token->setUserIdentifier($userIdentifier);
        foreach ($scopes as $scope) {
            $token->addScope($scope);
        }
        return $token;
    }

    public function persistNewAccessToken(AccessTokenEntityInterface $accessTokenEntity): void
    {
        $client = $accessTokenEntity->getClient();
        if (!$client instanceof LeagueClient) {
            return;
        }

        $doctrineEntity = new AccessToken();
        $doctrineEntity->setClient($client->getWrappedClient());
        $doctrineEntity->setIdentifier($accessTokenEntity->getIdentifier());
        $doctrineEntity->setExpiryDateTime(\DateTime::createFromImmutable($accessTokenEntity->getExpiryDateTime()));
        $doctrineEntity->setUserIdentifier($accessTokenEntity->getUserIdentifier() ? (string) $accessTokenEntity->getUserIdentifier() : null);
        $scopes = \array_map(fn(ScopeEntityInterface $s) => $s->getIdentifier(), $accessTokenEntity->getScopes());
        $doctrineEntity->setScopes($scopes);
        $this->doctrineTokenRepository->add($doctrineEntity);

        // Create a corresponding ConnectionData so this OAuth token is
        // resolved through the unified ConnectionData provider layer.
        $userIdentifier = $accessTokenEntity->getUserIdentifier();
        if ($userIdentifier === null) {
            return;
        }

        $account = $this->accountRepository->findByAccountIdentifierAndAuthenticationProviderName(
            (string) $userIdentifier,
            'Neos.Neos:Backend'
        );
        if ($account === null) {
            return;
        }

        $clientId = $client->getIdentifier();

        $party = $this->partyRepository->findOneHavingAccount($account);
        if ($party === null) {
            return;
        }

        $connectionData = new ConnectionData();
        $connectionData->setToken($accessTokenEntity->getIdentifier());
        $connectionData->setSourceIdentifier("oauth:{$clientId}");
        $connectionData->setName("OAuth: " . $client->getWrappedClient()->getName());
        $connectionData->setParty($party);
        $connectionData->setAccount($account);

        $this->connectionDataRepository->add($connectionData);
    }

    public function revokeAccessToken($tokenId): void
    {
        $token = $this->doctrineTokenRepository->findOneByIdentifier((string) $tokenId);
        if ($token !== null) {
            $token->setRevoked(true);
            $this->doctrineTokenRepository->update($token);
        }
    }

    public function isAccessTokenRevoked($tokenId): bool
    {
        $token = $this->doctrineTokenRepository->findOneByIdentifier((string) $tokenId);
        return $token === null || $token->isRevoked();
    }

    public function findByIdentifier(string $tokenId): ?AccessToken
    {
        return $this->doctrineTokenRepository->findOneByIdentifier($tokenId);
    }
}
