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
use Contao\Message;
use Psr\Log\LoggerInterface;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\RouterInterface;
use Symfony\Component\Security\Csrf\CsrfToken;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementDeniedException;
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanSummary;

/**
 * The backend "Run scan" action.
 *
 * AUDIT ONLY. It runs the same {@see ScanRunner} the CLI command uses — read
 * configuration and database state, persist the scan and its findings — and
 * changes nothing on the site.
 *
 * Guards, in order: POST only (route), backend scope (route + Contao's
 * automatic request-token check), an explicit request-token re-check here, and
 * the "access the Security Suite dashboard module" permission.
 */
final class ScanController
{
    public function __construct(
        private readonly ScanRunner $scanRunner,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly RouterInterface $router,
        private readonly ContaoFramework $framework,
        private readonly string $csrfTokenName,
        private readonly EntitlementPolicy $entitlement,
        private readonly ?LoggerInterface $logger = null,
        private readonly RemediationText $text = new RemediationText(),
    ) {
    }

    public function __invoke(Request $request): RedirectResponse
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the security scan action.');
        }

        if (!$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Dashboard->value)) {
            throw new AccessDeniedException('Not allowed to run a Security Suite scan.');
        }

        // A signed valid licence (Free or Pro) is required to run an audit. Unlicensed is NOT Free. The
        // scan service enforces the same rule itself; this check only gives a friendly answer.
        if (!$this->entitlement->canAnalyse()) {
            Message::addError($this->text->t('scan.licenceRequired'));

            return $this->dashboard();
        }

        try {
            $user = $this->security->getUser();
            $actor = $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username ? $user->username : null;

            $summary = $this->scanRunner->run(ScanTrigger::Manual, $actor);

            Message::addConfirmation($this->message($summary));
        } catch (EntitlementDeniedException) {
            Message::addError($this->text->t('scan.licenceRequired'));
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite manual scan failed.', ['exception' => $e::class, 'message' => $e->getMessage()]);
            Message::addError($this->text->t('scan.failed'));
        }

        return $this->dashboard();
    }

    private function dashboard(): RedirectResponse
    {
        return new RedirectResponse(
            $this->router->generate('contao_backend', ['do' => SecuritySuiteModule::Dashboard->value]),
        );
    }

    private function message(ScanSummary $summary): string
    {
        $parts = [\sprintf(
            $this->text->t('scan.done'),
            $summary->totalChecks,
            $summary->passedChecks,
            $summary->openFindingsTotal(),
        )];

        if ($summary->score->hasScore()) {
            $parts[] = \sprintf($this->text->t('scan.score'), $summary->score->total, $summary->score->implementedCheckCount);
        }

        if ($summary->erroredChecks() > 0) {
            $parts[] = \sprintf($this->text->t('scan.errored'), $summary->erroredChecks());
        }

        return implode(' ', $parts);
    }
}
