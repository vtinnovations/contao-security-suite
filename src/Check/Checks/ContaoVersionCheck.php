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

namespace Vtinnovations\ContaoSecuritySuite\Check\Checks;

use Contao\CoreBundle\ContaoCoreBundle;
use Vtinnovations\ContaoSecuritySuite\Check\CheckCategory;
use Vtinnovations\ContaoSecuritySuite\Check\CheckResult;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;

/**
 * Reports the installed Contao version. Informational only: it does not claim
 * the version is the latest or that it is vulnerable/safe — that needs a
 * trustworthy advisory source, which arrives in a later stage.
 */
final class ContaoVersionCheck implements SecurityCheck
{
    public function key(): string
    {
        return 'contao.version';
    }

    public function category(): string
    {
        return CheckCategory::CONTAO_CORE;
    }

    public function run(): CheckResult
    {
        $version = ContaoCoreBundle::getVersion();

        return CheckResult::info(
            $this->key(),
            CheckCategory::CONTAO_CORE,
            'Contao version',
            \sprintf('Contao %s is installed. Comparison against published security advisories is added in a later stage.', $version),
            ['Installed Contao version: '.$version],
        );
    }
}
