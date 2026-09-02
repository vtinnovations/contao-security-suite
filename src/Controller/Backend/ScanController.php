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
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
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
        private readonly ?LoggerInterface $logger = null,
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

        try {
            $user = $this->security->getUser();
            $actor = $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username ? $user->username : null;

            $summary = $this->scanRunner->run(ScanTrigger::Manual, $actor);

            Message::addConfirmation($this->message($summary));
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite manual scan failed.', ['exception' => $e::class, 'message' => $e->getMessage()]);
            Message::addError('The security audit could not be completed. See the application log for details.');
        }

        return new RedirectResponse(
            $this->router->generate('contao_backend', ['do' => SecuritySuiteModule::Dashboard->value]),
        );
    }

    private function message(ScanSummary $summary): string
    {
        $parts = [\sprintf(
            'Security audit completed: %d checks, %d passed, %d finding(s) open.',
            $summary->totalChecks,
            $summary->passedChecks,
            $summary->openFindingsTotal(),
        )];

        if ($summary->score->hasScore()) {
            $parts[] = \sprintf('Score: %d/100 (based on %d implemented checks).', $summary->score->total, $summary->score->implementedCheckCount);
        }

        if ($summary->erroredChecks() > 0) {
            $parts[] = \sprintf('%d check(s) could not run.', $summary->erroredChecks());
        }

        return implode(' ', $parts);
    }
}
