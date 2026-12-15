<?php

declare(strict_types=1);

namespace Neos\Flow\Persistence\Doctrine\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261213170000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Replace the former read/write and role scopes with account-based MCP access.';
    }

    public function up(Schema $schema): void
    {
        $formerScopes = ['mcp/read', 'mcp/write', 'neos/editor', 'neos/admin'];
        foreach (['client', 'authcode', 'accesstoken'] as $model) {
            $table = 'sjs_neos_mcp_oauth_domain_model_' . $model;
            foreach ($this->connection->fetchAllAssociative('SELECT persistence_object_identifier, scopes FROM ' . $table . ' WHERE scopes IS NOT NULL') as $row) {
                $scopes = \explode(',', $row['scopes']);
                if (\array_intersect($scopes, $formerScopes) === []) {
                    continue;
                }
                $scopes = \array_values(\array_unique(\array_map(
                    static fn(string $scope): string => \in_array($scope, $formerScopes, true) ? 'mcp/access' : $scope,
                    $scopes
                )));
                $this->addSql('UPDATE ' . $table . ' SET scopes = ? WHERE persistence_object_identifier = ?', [
                    \implode(',', $scopes), $row['persistence_object_identifier'],
                ]);
            }
        }
    }

    public function down(Schema $schema): void
    {
        $this->throwIrreversibleMigrationException('The merged scope does not retain the original scope selection.');
    }
}
