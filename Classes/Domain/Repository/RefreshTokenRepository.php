<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Domain\Repository;

use Neos\Flow\Annotations as Flow;
use Neos\Flow\Persistence\Repository;
use SJS\Neos\MCP\OAuth\Domain\Model\RefreshToken;

#[Flow\Scope('singleton')]
class RefreshTokenRepository extends Repository
{
    /** @return \Neos\Flow\Persistence\QueryResultInterface<RefreshToken> */
    public function findAll(): \Neos\Flow\Persistence\QueryResultInterface
    {
        /** @var \Neos\Flow\Persistence\QueryResultInterface<RefreshToken> $result */
        $result = parent::findAll();
        return $result;
    }

    public function findOneByIdentifier(string $identifier): ?RefreshToken
    {
        $query = $this->createQuery();
        $query->matching($query->equals('identifier', $identifier));
        $entity = $query->execute()->getFirst();
        if ($entity !== null && !$entity instanceof RefreshToken) {
            throw new \UnexpectedValueException('The query did not return a RefreshToken entity.');
        }
        return $entity;
    }
}
