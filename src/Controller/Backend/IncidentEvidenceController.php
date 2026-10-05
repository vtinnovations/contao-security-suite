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

namespace Vtinnovations\ContaoSecuritySuite\Controller\Backend;

use Contao\BackendUser;
use Contao\CoreBundle\Csrf\ContaoCsrfTokenManager;
use Contao\CoreBundle\Exception\AccessDeniedException;
use Contao\CoreBundle\Exception\InvalidRequestTokenException;
use Contao\CoreBundle\Framework\ContaoFramework;
use Contao\CoreBundle\Security\ContaoCorePermissions;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\RouterInterface;
use Symfony\Component\Security\Csrf\CsrfToken;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Incidents\IncidentEvidenceService;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/** Pro-only, bounded, secret-free incident evidence response. */
final class IncidentEvidenceController
{
    public function __construct(
        private readonly IncidentEvidenceService $evidence,
        private readonly ContaoCsrfTokenManager $csrf,
        private readonly ContaoFramework $framework,
        private readonly EntitlementPolicy $entitlement,
        private readonly Security $security,
        private readonly RouterInterface $router,
        private readonly string $csrfTokenName,
    ) {
    }

    public function __invoke(Request $request, string $format): Response
    {
        $this->framework->initialize();
        if (!$request->isMethod('POST')) throw new AccessDeniedException('POST required.');
        if (!$this->csrf->isTokenValid(new CsrfToken($this->csrfTokenName, (string) $request->request->get('REQUEST_TOKEN')))) throw new InvalidRequestTokenException('Invalid request token.');
        if (!$this->entitlement->isPro() || !$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Login->value)) throw new AccessDeniedException('Incident evidence requires Pro access.');
        $ip = trim((string) $request->request->get('ip'));
        if (false === filter_var($ip, FILTER_VALIDATE_IP)) throw new AccessDeniedException('A valid source IP is required.');
        $now = new \DateTimeImmutable();
        $from = $this->date((string) $request->request->get('from'), $now->modify('-7 days'));
        $to = $this->date((string) $request->request->get('to'), $now);
        if ($from > $to || $from < $now->modify('-30 days')) throw new AccessDeniedException('The evidence window must be within the last 30 days.');
        $report = $this->evidence->report($ip, $from, $to->setTime(23, 59, 59));
        $this->evidence->recordExport($ip, $format);
        return match ($format) {
            'json' => new Response(json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), 200, ['Content-Type' => 'application/json', 'Content-Disposition' => 'attachment; filename="security-suite-incident.json"']),
            'html' => new Response($this->evidence->html($report), 200, ['Content-Type' => 'text/html; charset=UTF-8']),
            default => new Response($this->evidence->csv($report), 200, ['Content-Type' => 'text/csv; charset=UTF-8', 'Content-Disposition' => 'attachment; filename="security-suite-incident.csv"']),
        };
    }

    private function date(string $raw, \DateTimeImmutable $fallback): \DateTimeImmutable
    {
        if ('' === $raw || 1 !== preg_match('/^\d{4}-\d{2}-\d{2}$/', $raw)) return $fallback;
        try { return new \DateTimeImmutable($raw); } catch (\Throwable) { return $fallback; }
    }
}
