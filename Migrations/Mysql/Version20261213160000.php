<?php

declare(strict_types=1);

namespace Neos\Flow\Persistence\Doctrine\Migrations;

use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;

final class Version20261213160000 extends AbstractMigration
{
    public function getDescription(): string
    {
        return 'Allow empty OAuth scope lists, which Doctrine simple_array stores as NULL.';
    }

    public function up(Schema $schema): void
    {
        foreach (['client', 'authcode', 'accesstoken'] as $model) {
            $this->addSql('ALTER TABLE sjs_neos_mcp_oauth_domain_model_' . $model
                . ' MODIFY scopes LONGTEXT DEFAULT NULL COMMENT \'(DC2Type:simple_array)\'');
        }
    }

    public function down(Schema $schema): void
    {
        foreach (['client', 'authcode', 'accesstoken'] as $model) {
            $table = 'sjs_neos_mcp_oauth_domain_model_' . $model;
            $this->addSql('UPDATE ' . $table . ' SET scopes = \'\' WHERE scopes IS NULL');
            $this->addSql('ALTER TABLE ' . $table
                . ' MODIFY scopes LONGTEXT NOT NULL COMMENT \'(DC2Type:simple_array)\'');
        }
    }
}
