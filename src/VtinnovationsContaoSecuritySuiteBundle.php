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

namespace Vtinnovations\ContaoSecuritySuite;

use Symfony\Component\DependencyInjection\Extension\ExtensionInterface;
use Symfony\Component\HttpKernel\Bundle\Bundle;
use Vtinnovations\ContaoSecuritySuite\DependencyInjection\VtinnovationsContaoSecuritySuiteExtension;

class VtinnovationsContaoSecuritySuiteBundle extends Bundle
{
    private ?ExtensionInterface $containerExtension = null;

    public function getContainerExtension(): ?ExtensionInterface
    {
        return $this->containerExtension ??= new VtinnovationsContaoSecuritySuiteExtension();
    }

    public function getPath(): string
    {
        return \dirname(__DIR__);
    }
}
