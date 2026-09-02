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

namespace Vtinnovations\ContaoSecuritySuite\Users;

/**
 * One Contao backend user group with its parsed permission blobs. The analysis
 * helpers are deliberately conservative: broad access is described as "review
 * recommended", never as "insecure".
 */
final readonly class BackendGroup
{
    /**
     * @param list<string> $modules       allowed backend modules
     * @param list<string> $fileOperations allowed file operations (f1..f6)
     * @param list<string> $fileMounts     mounted file folder UUIDs
     * @param list<string> $pageMounts     mounted page ids
     * @param list<string> $allowedFields  "alexf" — protected fields the group may edit
     */
    public function __construct(
        public int $id,
        public string $name,
        public array $modules,
        public array $fileOperations,
        public array $fileMounts,
        public array $pageMounts,
        public array $allowedFields,
        public bool $isDisabled,
        public int $memberCount = 0,
    ) {
    }

    public function canManageAccounts(): bool
    {
        return \count(array_intersect(['user', 'group'], $this->modules)) > 0;
    }

    public function canEditTemplatesOrThemes(): bool
    {
        return \count(array_intersect(['tpl_editor', 'themes', 'theme_import', 'tpl_default'], $this->modules)) > 0;
    }

    public function canManageSettings(): bool
    {
        return \count(array_intersect(['settings', 'maintenance', 'system_settings'], $this->modules)) > 0;
    }

    public function canDeleteFiles(): bool
    {
        return \in_array('f4', $this->fileOperations, true);
    }

    public function moduleCount(): int
    {
        return \count($this->modules);
    }

    /**
     * Human-readable review flags for the group audit. An empty list means
     * "nothing stood out" — it is never a clean bill of health, just no flags.
     *
     * @return list<string>
     */
    public function reviewFlags(): array
    {
        $flags = [];

        if ($this->canManageAccounts()) {
            $flags[] = 'Can create or edit backend users and/or groups (user / group module)';
        }

        if ($this->canManageSettings()) {
            $flags[] = 'Can access system settings or maintenance';
        }

        if ($this->canEditTemplatesOrThemes()) {
            $flags[] = 'Can edit templates or themes (code execution surface)';
        }

        if ($this->canDeleteFiles() && \count($this->fileMounts) > 0) {
            $flags[] = 'Can delete files in one or more mounted folders';
        }

        if ($this->moduleCount() >= 12) {
            $flags[] = \sprintf('Broad module access (%d backend modules)', $this->moduleCount());
        }

        return $flags;
    }

    public function isBroadlyPrivileged(): bool
    {
        return [] !== $this->reviewFlags();
    }
}
