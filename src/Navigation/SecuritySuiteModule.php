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

namespace Vtinnovations\ContaoSecuritySuite\Navigation;

use Vtinnovations\ContaoSecuritySuite\Enum\SecurityDiscipline;

/**
 * Single source of truth for the Security Suite backend navigation.
 *
 * The Contao BE_MOD registration, the icon stylesheet and the section screens
 * are all driven from this enum so a future section is added in exactly one
 * place.
 *
 * Since the "Settings → Security Suite" change the suite no longer owns a
 * top-level backend group: every case is registered inside Contao's core
 * `system` group, only {@see self::Dashboard} is visible there (as the single
 * "Security Suite" entry point), and every other case is hidden from the left
 * navigation but still permission-checked and reachable. Navigation between
 * sections happens through the suite's own horizontal tab bar.
 */
enum SecuritySuiteModule: string
{
    case Dashboard = 'security_suite_dashboard';
    case Issues = 'security_suite_issues';
    case Events = 'security_suite_events';
    case Login = 'security_suite_login';
    case Csp = 'security_suite_csp';
    case Headers = 'security_suite_headers';
    case Users = 'security_suite_users';
    case Files = 'security_suite_files';
    case Extensions = 'security_suite_extensions';
    case System = 'security_suite_system';
    case Reports = 'security_suite_reports';
    case Settings = 'security_suite_settings';

    /** Contao core backend module group the suite lives in ("System / Settings"). */
    public const GROUP = 'system';

    public function isDashboard(): bool
    {
        return self::Dashboard === $this;
    }

    /**
     * Whether this section is fully implemented and gets its own backend module
     * class. Everything else shares the honest {@see \Vtinnovations\ContaoSecuritySuite\Backend\SectionModule}
     * roadmap screen.
     */
    public function isImplemented(): bool
    {
        return \in_array($this, [
            self::Dashboard, self::Issues, self::Events, self::Login, self::Csp,
            self::Headers, self::Users, self::Files, self::Extensions,
            self::System, self::Reports, self::Settings,
        ], true);
    }

    /**
     * Only the Dashboard appears as a navigation entry ("Settings → Security
     * Suite"); every other section is hidden and reached through the tab bar.
     */
    public function hideInBackendNavigation(): bool
    {
        return !$this->isDashboard();
    }

    /** Icon identifier from the suite icon sprite / nav stylesheet. */
    public function icon(): string
    {
        return match ($this) {
            self::Dashboard => 'module-dashboard',
            self::Issues => 'module-issues',
            self::Events => 'module-events',
            self::Login => 'module-login',
            self::Csp => 'module-csp',
            self::Headers => 'module-headers',
            self::Users => 'module-users',
            self::Files => 'module-files',
            self::Extensions => 'module-extensions',
            self::System => 'module-system',
            self::Reports => 'module-reports',
            self::Settings => 'module-settings',
        };
    }

    /**
     * Which conceptual class the section mostly belongs to. Used to group the
     * placeholder screens and to explain the section's purpose.
     */
    public function discipline(): SecurityDiscipline
    {
        return match ($this) {
            self::Events, self::Login => SecurityDiscipline::Monitor,
            self::Issues, self::Csp, self::Headers, self::Users, self::Files, self::Extensions, self::System, self::Reports => SecurityDiscipline::Audit,
            self::Dashboard, self::Settings => SecurityDiscipline::Audit,
        };
    }

    /**
     * The finding categories (see {@see \Vtinnovations\ContaoSecuritySuite\Check\CheckCategory})
     * this section owns — the ones a section-level "Fix all issues" (#6) acts on. Sections that
     * aggregate rather than own findings (Dashboard, Security Issues, Events, Reports) return [].
     *
     * @return list<string>
     */
    public function findingCategories(): array
    {
        return match ($this) {
            self::Csp => ['csp'],
            self::Headers => ['http_headers', 'ssl_tls'],
            self::Files => ['file_security'],
            self::Extensions => ['extensions'],
            self::System => ['server_configuration', 'contao_core'],
            self::Users => ['user_security'],
            self::Login => ['authentication'],
            self::Settings => ['monitoring'],
            default => [],
        };
    }

    /** Whether a section-level "Fix all issues" affordance applies to this section. */
    public function ownsFindings(): bool
    {
        return [] !== $this->findingCategories();
    }

    /**
     * @return list<self>
     */
    public static function sections(): array
    {
        return array_values(array_filter(self::cases(), static fn (self $m): bool => !$m->isDashboard()));
    }
}
