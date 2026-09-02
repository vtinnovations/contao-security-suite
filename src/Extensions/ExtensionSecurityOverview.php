<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 */

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Extensions;

/**
 * Read-only view model for the Extensions screen. The package inventory and
 * Composer integrity are read from local files (cheap); the vulnerability
 * report is read from the cached last audit — this class never runs
 * `composer audit`.
 */
final class ExtensionSecurityOverview
{
    private const TABS = ['extensions', 'dependencies', 'advisories', 'integrity'];

    public function __construct(
        private readonly ComposerInventory $inventory,
        private readonly ComposerIntegrityAnalyzer $integrity,
        private readonly DependencyAudit $audit,
    ) {
    }

    public function build(?string $tab): ExtensionSecurityView
    {
        $tab = \in_array($tab, self::TABS, true) ? (string) $tab : 'extensions';

        return new ExtensionSecurityView(
            inventoryAvailable: $this->inventory->isAvailable(),
            contaoExtensions: $this->inventory->contaoExtensions(),
            dependencies: $this->inventory->dependencies(),
            abandoned: $this->inventory->abandoned(),
            contaoCoreVersion: $this->inventory->contaoCoreVersion(),
            audit: $this->audit->cached(),
            auditRanAt: $this->audit->lastRunAt(),
            integrity: $this->integrity->analyze(),
            tab: $tab,
        );
    }
}
