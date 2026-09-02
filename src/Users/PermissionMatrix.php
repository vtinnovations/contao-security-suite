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
 * A compact "who can do what" overview across backend groups: a handful of
 * high-level capabilities rather than a raw permission dump. Per-group detail
 * stays available through the group list.
 */
final readonly class PermissionMatrix
{
    /** capability key => human label. */
    public const CAPABILITIES = [
        'accounts' => 'Manage users / groups',
        'settings' => 'System settings',
        'templates' => 'Templates / themes',
        'files_delete' => 'Delete files',
        'pages' => 'Site structure',
        'broad' => 'Broad module access',
    ];

    /**
     * @param list<BackendGroup>              $groups
     * @param array<int, array<string, bool>> $grid   group id => capability key => granted
     */
    public function __construct(
        public array $groups,
        public array $grid,
    ) {
    }

    /**
     * @return array<string, string>
     */
    public function capabilities(): array
    {
        return self::CAPABILITIES;
    }

    public static function build(BackendGroup ...$groups): self
    {
        $grid = [];

        foreach ($groups as $group) {
            $grid[$group->id] = [
                'accounts' => $group->canManageAccounts(),
                'settings' => $group->canManageSettings(),
                'templates' => $group->canEditTemplatesOrThemes(),
                'files_delete' => $group->canDeleteFiles(),
                'pages' => \count($group->pageMounts) > 0 || \in_array('page', $group->modules, true),
                'broad' => $group->moduleCount() >= 12,
            ];
        }

        return new self(array_values($groups), $grid);
    }
}
