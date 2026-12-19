<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Domain\Repository;

use Neos\Flow\Annotations as Flow;
use Neos\Flow\Persistence\QueryResultInterface;
use Neos\Flow\Persistence\Repository;
use SJS\Neos\MCP\OAuth\Domain\Model\AccessToken;
use SJS\Neos\MCP\OAuth\Domain\Model\Client;

#[Flow\Scope('singleton')]
class AccessTokenRepository extends Repository
{
    /** @return \Neos\Flow\Persistence\QueryResultInterface<AccessToken> */
    public function findAll(): \Neos\Flow\Persistence\QueryResultInterface
    {
        /** @var \Neos\Flow\Persistence\QueryResultInterface<AccessToken> $result */
        $result = parent::findAll();
        return $result;
    }

    public function findOneByIdentifier(string $identifier): ?AccessToken
    {
        $query = $this->createQuery();
        $query->matching($query->equals('identifier', $identifier));
        $entity = $query->execute()->getFirst();
        if ($entity !== null && !$entity instanceof AccessToken) {
            throw new \UnexpectedValueException('The query did not return a AccessToken entity.');
        }
        return $entity;
    }

    /**
     * @return QueryResultInterface<AccessToken>
     */
    public function findByClient(Client $client): QueryResultInterface
    {
        $query = $this->createQuery();
        $query->matching($query->equals('client', $client));
        return $query->execute();
    }

    /**
     * @return QueryResultInterface<AccessToken>
     */
    public function findAllTokens(): QueryResultInterface
    {
        return $this->createQuery()->execute();
    }
}
