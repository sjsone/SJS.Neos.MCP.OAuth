<?php

declare(strict_types=1);

namespace SJS\Neos\MCP\OAuth\Domain\Repository;

use Neos\Flow\Annotations as Flow;
use Neos\Flow\Persistence\Repository;
use SJS\Neos\MCP\OAuth\Domain\Model\AuthCode;

#[Flow\Scope('singleton')]
class AuthCodeRepository extends Repository
{
    /** @return \Neos\Flow\Persistence\QueryResultInterface<AuthCode> */
    public function findAll(): \Neos\Flow\Persistence\QueryResultInterface
    {
        /** @var \Neos\Flow\Persistence\QueryResultInterface<AuthCode> $result */
        $result = parent::findAll();
        return $result;
    }

    public function findOneByIdentifier(string $identifier): ?AuthCode
    {
        $query = $this->createQuery();
        $query->matching($query->equals('identifier', $identifier));
        $entity = $query->execute()->getFirst();
        if ($entity !== null && !$entity instanceof AuthCode) {
            throw new \UnexpectedValueException('The query did not return a AuthCode entity.');
        }
        return $entity;
    }
}
