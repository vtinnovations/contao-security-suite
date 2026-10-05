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

namespace Vtinnovations\ContaoSecuritySuite\Protection;

use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/** Reuses the malicious-path catalogue for honest application/server guidance. */
final class SensitivePathHardeningService
{
    public function __construct(
        private readonly ProbeSignatureCatalog $catalog,
        private readonly SecuritySuiteSettings $settings,
    ) {
    }

    public function matches(string $path): bool
    {
        return $this->settings->sensitivePathProtectionEnabled() && null !== $this->catalog->match($path);
    }

    public function apacheSnippet(): string
    {
        return <<<'APACHE'
# Contao Security Suite — optional sensitive-path hardening.
# Add inside the relevant virtual host/document-root configuration and reload Apache.
# The Security Suite does not apply this automatically.
<FilesMatch "^(\.env|\.git|composer\.(json|lock)|.*\.(sql|sql\.gz|bak|old|orig|swp|zip|tar|tgz))$">
    Require all denied
</FilesMatch>
APACHE;
    }

    public function nginxSnippet(): string
    {
        return <<<'NGINX'
# Contao Security Suite — optional sensitive-path hardening.
# Add inside the relevant server{} block and reload nginx.
# The Security Suite does not apply this automatically.
location ~ (^|/)(\.env|\.git(?:/|$)|composer\.(json|lock)$|.*\.(sql|sql\.gz|bak|old|orig|swp|zip|tar|tgz)$) {
    return 404;
}
NGINX;
    }

    public function limitation(): string
    {
        return 'Application-level denial only applies when the request reaches Contao/PHP. A web server or CDN can serve an existing static file before PHP runs; use the generated Apache/nginx rule or the Files remediation for that case.';
    }
}
