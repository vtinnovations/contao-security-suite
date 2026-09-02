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
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\Security\Csrf\CsrfToken;
use Twig\Environment;
use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportBuilder;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportCsvExporter;
use Vtinnovations\ContaoSecuritySuite\Reports\ReportRequest;
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/**
 * Exports a report as CSV or a print-friendly HTML page (for the browser's
 * "Save as PDF"). No large PDF library is added.
 *
 * POST + backend scope + request-token re-check + "access the Reports module"
 * permission. Read-only. Every CSV cell is formula-injection-safe and no
 * secrets are ever in a report. A successful export is recorded as a security
 * event.
 */
final class ReportExportController
{
    public function __construct(
        private readonly ReportBuilder $builder,
        private readonly ReportCsvExporter $csv,
        private readonly SecuritySuiteSettings $settings,
        private readonly SecurityEventRepository $events,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly ContaoFramework $framework,
        private readonly Clock $clock,
        private readonly Environment $twig,
        private readonly \Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement,
        private readonly string $csrfTokenName,
    ) {
    }

    public function __invoke(Request $request, string $format): Response
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the report export.');
        }

        if (!$this->entitlement->isPro()) {
            throw new AccessDeniedException('This Contao Security Suite feature requires a Pro licence.');
        }

        if (!$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Reports->value)) {
            throw new AccessDeniedException('Not allowed to export Security Suite reports.');
        }

        $reportRequest = ReportRequest::fromRequest($request->request->all(), $this->clock->now(), $this->settings->reportDefaultRange());
        $view = $this->builder->build($reportRequest);

        $this->events->recordEvent(
            EventType::ReportExported,
            Severity::Info,
            'info',
            'reports',
            \sprintf('%s report exported (%s) by %s', $view->title, $format, $this->actor()),
            ['type' => $reportRequest->type->value, 'format' => $format, 'mode' => $reportRequest->mode, 'actor' => $this->actor()],
        );

        if ('print' === $format) {
            $html = $this->twig->render('@Contao/be_security_suite_report_print.html.twig', ['view' => $view]);
            $response = new Response($html);
            $response->headers->set('Content-Type', 'text/html; charset=UTF-8');

            return $response;
        }

        $filename = $this->csv->filename($view);

        $response = new StreamedResponse(function () use ($view): void {
            $out = fopen('php://output', 'wb');
            fwrite($out, "\xEF\xBB\xBF");

            foreach ($this->csv->lines($view) as $line) {
                fwrite($out, $line);
            }

            fclose($out);
        });

        $response->headers->set('Content-Type', 'text/csv; charset=UTF-8');
        $response->headers->set('Content-Disposition', 'attachment; filename="'.$filename.'"');
        $response->headers->set('X-Content-Type-Options', 'nosniff');

        return $response;
    }

    private function actor(): string
    {
        $user = $this->security->getUser();

        return $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username ? $user->username : 'unknown';
    }
}
