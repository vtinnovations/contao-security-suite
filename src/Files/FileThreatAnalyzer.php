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

namespace Vtinnovations\ContaoSecuritySuite\Files;

use Vtinnovations\ContaoSecuritySuite\Enum\Severity;

/**
 * Turns a list of {@see ScannedFile}s into cautious {@see FileFinding}s:
 * sensitive files that should never be web-reachable, suspicious executables in
 * upload areas, image files that actually contain PHP, and unsafe permissions.
 *
 * It never inspects file contents beyond a short header sniff, and never makes
 * a malware claim.
 */
final class FileThreatAnalyzer
{
    /** basename / suffix patterns for files that must not be publicly served. */
    private const SENSITIVE_PATTERNS = [
        '/^\.env(\..+)?$/' => 'Environment file — may contain the app secret, database credentials and API keys',
        '/^\.htpasswd$/' => 'HTTP basic-auth password file',
        '/^(id_rsa|id_ed25519|id_dsa)$/' => 'Private SSH key',
        '/\.(pem|key|p12|pfx)$/' => 'Private key / certificate material',
        '/\.(sql|sqlite|sqlite3|dump)$/' => 'Database dump or database file',
        '/\.(sql\.gz|sql\.zip|tar\.gz|tgz|zip|bak|old|orig|save|swp)$/' => 'Backup / archive / editor swap file',
        '/~$/' => 'Editor backup file',
        '/\.(log)$/' => 'Log file',
        '/^(phpinfo|info|test|adminer|php_info)\.php$/' => 'Diagnostic / admin utility script',
        '/\.(git|svn)(\/|$)/' => 'Version-control metadata',
    ];

    /** Executable / script extensions that are suspicious inside an upload area. */
    private const SCRIPT_EXTENSIONS = ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'sh', 'bash', 'pl', 'py', 'cgi', 'rb'];

    private const IMAGE_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'svg', 'ico', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'csv'];

    public function __construct(
        private readonly FileScanScope $scope,
    ) {
    }

    /**
     * @param list<ScannedFile> $files
     *
     * @return list<FileFinding>
     */
    public function analyze(array $files): array
    {
        $findings = [];

        foreach ($files as $file) {
            $findings = array_merge(
                $findings,
                $this->sensitive($file),
                $this->suspicious($file),
                $this->mimeMismatch($file),
                $this->permissions($file),
            );
        }

        return $findings;
    }

    /**
     * @return list<FileFinding>
     */
    private function sensitive(ScannedFile $file): array
    {
        $base = $file->basename();

        foreach (self::SENSITIVE_PATTERNS as $pattern => $description) {
            if (preg_match($pattern, $base) || preg_match($pattern, $file->path)) {
                // Only public exposure of a sensitive file is a real finding;
                // a .env at the project root is expected.
                if (!$file->public) {
                    return [];
                }

                return [new FileFinding(
                    FileFinding::KIND_SENSITIVE,
                    Severity::High,
                    $file->path,
                    $description.'. It sits below the document root and may be downloadable over HTTP.',
                    null,
                )];
            }
        }

        // composer.json / composer.lock are only sensitive when publicly served.
        if ($file->public && \in_array($base, ['composer.json', 'composer.lock'], true)) {
            return [new FileFinding(
                FileFinding::KIND_SENSITIVE,
                Severity::Low,
                $file->path,
                'Composer manifest below the document root. It discloses your exact dependency versions to anyone; move it out of the web root.',
                null,
            )];
        }

        return [];
    }

    /**
     * @return list<FileFinding>
     */
    private function suspicious(ScannedFile $file): array
    {
        if (!$file->uploadArea) {
            return [];
        }

        $ext = $file->extension();
        $base = $file->basename();

        if (\in_array($ext, self::SCRIPT_EXTENSIONS, true)) {
            return [new FileFinding(
                FileFinding::KIND_SUSPICIOUS,
                'phar' === $ext || \in_array($ext, ['php', 'phtml', 'php5'], true) ? Severity::High : Severity::Medium,
                $file->path,
                'Suspicious executable / script file in an upload area. Uploads should never contain server-executable code — review recommended.',
                null,
            )];
        }

        // Double extension: image.jpg.php, invoice.pdf.phtml
        if (preg_match('/\.(' . implode('|', self::IMAGE_EXTENSIONS) . ')\.(' . implode('|', self::SCRIPT_EXTENSIONS) . ')$/i', $base)) {
            return [new FileFinding(
                FileFinding::KIND_SUSPICIOUS,
                Severity::High,
                $file->path,
                'Double file extension ending in an executable type — a classic upload-filter bypass. Review recommended.',
                null,
            )];
        }

        if ('.htaccess' === $base) {
            return [new FileFinding(
                FileFinding::KIND_SUSPICIOUS,
                Severity::Medium,
                $file->path,
                'Unexpected .htaccess file inside a writable upload area — it could re-enable script execution. Review its contents.',
                null,
            )];
        }

        if (str_starts_with($base, '.') && $file->executable && '' === $ext) {
            return [new FileFinding(
                FileFinding::KIND_SUSPICIOUS,
                Severity::Medium,
                $file->path,
                'Hidden executable file in an upload area. Review recommended.',
                null,
            )];
        }

        return [];
    }

    /**
     * @return list<FileFinding>
     */
    private function mimeMismatch(ScannedFile $file): array
    {
        if (!$file->uploadArea || !$file->readable) {
            return [];
        }

        $ext = $file->extension();

        if (!\in_array($ext, ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp'], true)) {
            return [];
        }

        $head = @file_get_contents($this->scope->projectDir().'/'.$file->path, false, null, 0, 512);

        if (false === $head || '' === $head) {
            return [];
        }

        if (preg_match('/<\?php|<\?=|<\?\s|<script[^>]*>[^<]*eval/i', $head)) {
            return [new FileFinding(
                FileFinding::KIND_MIME_MISMATCH,
                Severity::High,
                $file->path,
                'A file with an image extension contains PHP or script markup in its first bytes. Review recommended.',
                null,
            )];
        }

        return [];
    }

    /**
     * @return list<FileFinding>
     */
    private function permissions(ScannedFile $file): array
    {
        if (!$file->worldWritable()) {
            return [];
        }

        $sensitive = \in_array($file->extension(), ['php', 'twig', 'yaml', 'yml', 'env'], true)
            || str_starts_with($file->path, 'config/')
            || str_starts_with($file->basename(), '.env');

        return [new FileFinding(
            FileFinding::KIND_PERMISSION,
            $sensitive ? Severity::High : Severity::Medium,
            $file->path,
            \sprintf('World-writable (%s). Any local process can modify this %s. Tighten to 0644 (files) / 0755 (directories) unless your hosting genuinely requires otherwise.',
                $file->permissionString(), $sensitive ? 'application file' : 'file'),
            null,
        )];
    }
}
