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

namespace Vtinnovations\ContaoSecuritySuite\Remediation;

use Vtinnovations\ContaoSecuritySuite\Enum\RemediationClass;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;

/**
 * Collects the tagged {@see RemediationHandler}s and resolves the one that
 * applies to a finding. The classification of a check with no handler comes
 * from the static {@see RemediationCatalog}.
 */
final class RemediationRegistry
{
    /** @var list<RemediationHandler> */
    private array $handlers;

    /**
     * @param iterable<RemediationHandler> $handlers
     */
    public function __construct(iterable $handlers, private readonly RemediationCatalog $catalog)
    {
        $this->handlers = array_values(iterator_to_array($handlers, false));
    }

    public function handlerFor(FindingRecord $finding): ?RemediationHandler
    {
        foreach ($this->handlers as $handler) {
            if ($handler->supports($finding)) {
                return $handler;
            }
        }

        return null;
    }

    public function handlerByKey(string $key): ?RemediationHandler
    {
        foreach ($this->handlers as $handler) {
            if ($handler->key() === $key) {
                return $handler;
            }
        }

        return null;
    }

    /**
     * The remediation class for a finding: the registered handler's class when one applies,
     * otherwise the catalog default.
     *
     * The class is never a promise the code cannot keep: when the catalog says a check is
     * automatically fixable but no handler is registered for it, it is reported as Assisted
     * (guided), so the "can be fixed" counts always come from handlers that really exist.
     */
    public function classFor(FindingRecord $finding): RemediationClass
    {
        $handler = $this->handlerFor($finding);

        if (null !== $handler) {
            return $handler->class();
        }

        $class = $this->catalog->classFor($finding->checkKey);

        return $class->isAutomatic() ? RemediationClass::Assisted : $class;
    }

    public function catalog(): RemediationCatalog
    {
        return $this->catalog;
    }
}
