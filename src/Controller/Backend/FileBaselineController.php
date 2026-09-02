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
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Files\FileBaselineRepository;
use Vtinnovations\ContaoSecuritySuite\Files\FileClassifier;
use Vtinnovations\ContaoSecuritySuite\Files\FilesystemScanner;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Establishes or updates the file-integrity baseline. A deliberate, confirmed
 * operation: it walks the bounded scan scope and records a hash/size/mtime per
 * application file, replacing any previous baseline transactionally, and records
 * a security event. A scan never does this on its own.
 *
 * Guards: POST only + `{action}` whitelisted (route), backend scope + Contao's
 * automatic token check, an explicit token re-check, and the "access the Files
 * module" permission.
 */
final class FileBaselineController
{
    public function __construct(
        private readonly FilesystemScanner $scanner,
        private readonly FileBaselineRepository $baseline,
        private readonly FileClassifier $classifier,
        private readonly SecurityEventRepository $events,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly RouterInterface $router,
        private readonly ContaoFramework $framework,
        private readonly \Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement,
        private readonly string $csrfTokenName,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function __invoke(Request $request, string $action): RedirectResponse
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the baseline action.');
        }

        if (!$this->entitlement->isPro()) {
            throw new AccessDeniedException('This Contao Security Suite feature requires a Pro licence.');
        }

        if (!$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Files->value)) {
            throw new AccessDeniedException('Not allowed to manage the file integrity baseline.');
        }

        $actor = $this->actor();
        $alreadyEstablished = $this->baseline->isEstablished();

        if ('establish' === $action && $alreadyEstablished) {
            Message::addError('A file integrity baseline already exists. Use "Update baseline" to replace it with the current state.');

            return $this->back();
        }

        if ('update' === $action && !$alreadyEstablished) {
            $action = 'establish';
        }

        try {
            $scan = $this->scanner->scan();
            $written = $this->baseline->replaceAll($scan['files'], $this->classifier);

            $this->events->recordEvent(
                'establish' === $action ? EventType::FileBaselineEstablished : EventType::FileBaselineUpdated,
                Severity::Info,
                'info',
                'files',
                \sprintf('File integrity baseline %s by %s (%d files)', 'establish' === $action ? 'established' : 'updated', $actor, $written),
                ['files' => $written, 'actor' => $actor],
            );

            Message::addConfirmation(\sprintf('File integrity baseline %s from %d application file(s).', 'establish' === $action ? 'established' : 'updated', $written));
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite file baseline action failed.', ['action' => $action, 'message' => $e->getMessage()]);
            Message::addError('The file integrity baseline could not be written. See the application log for details.');
        }

        return $this->back();
    }

    private function back(): RedirectResponse
    {
        return new RedirectResponse($this->router->generate('contao_backend', ['do' => SecuritySuiteModule::Files->value]));
    }

    private function actor(): string
    {
        $user = $this->security->getUser();

        return $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username ? $user->username : 'unknown';
    }
}
