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
use Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\ScanTrigger;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Files\FileChange;
use Vtinnovations\ContaoSecuritySuite\Files\FileFinding;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationException;
use Vtinnovations\ContaoSecuritySuite\Files\FileRemediationService;
use Vtinnovations\ContaoSecuritySuite\Files\FileSecurityScanner;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;

/**
 * Per-file remediation of a sensitive exposed file from the Files screen (#5).
 *
 *   quarantine  move the file into the non-public quarantine area (reversible).
 *   delete      permanently remove it (destructive — only from the custom
 *               confirmation dialog, never a browser confirm()).
 *
 * Guards (#32): POST only + `{action}` whitelisted (route), backend scope +
 * Contao's automatic token check, an explicit token re-check, a Pro entitlement
 * check, and the "access the Files module" permission. The path in the request
 * is never trusted — it is resolved against the *current* scan's sensitive
 * findings and re-validated by {@see FileRemediationService} before anything
 * happens. A GET can never reach this.
 */
final class FileActionController
{
    public function __construct(
        private readonly FileSecurityScanner $scanner,
        private readonly FileRemediationService $files,
        private readonly ScanRunner $scanRunner,
        private readonly SecurityEventRepository $events,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly RouterInterface $router,
        private readonly ContaoFramework $framework,
        private readonly EntitlementPolicy $entitlement,
        private readonly string $csrfTokenName,
        private readonly ?LoggerInterface $logger = null,
        private readonly RemediationText $text = new RemediationText(),
    ) {
    }

    public function __invoke(Request $request, string $action): RedirectResponse
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the file action.');
        }

        if (!$this->entitlement->allows(EntitlementPolicy::REMEDIATION)) {
            throw new AccessDeniedException('Automatic remediation requires Contao Security Suite Pro.');
        }

        if (!$this->mayRemediateFiles()) {
            throw new AccessDeniedException('Not allowed to remediate Security Suite file findings.');
        }

        $path = trim((string) $request->request->get('path'));
        $actor = $this->actor();

        // The path must be one the CURRENT scan flags — a sensitive exposure, a suspicious or
        // disguised upload, or a file ADDED since the integrity baseline. The request can never
        // name an arbitrary file (#6, #32).
        $this->scanner->reset();
        $scan = $this->scanner->scan();
        $sensitive = array_map(static fn (FileFinding $f): string => $f->path, $scan->findingsOfKind(FileFinding::KIND_SENSITIVE));
        $content = array_map(static fn (FileFinding $f): string => $f->path, [
            ...$scan->findingsOfKind(FileFinding::KIND_SUSPICIOUS),
            ...$scan->findingsOfKind(FileFinding::KIND_MIME_MISMATCH),
        ]);

        foreach ($scan->changes as $change) {
            if (FileChange::ADDED === $change->type) {
                $content[] = $change->path;
            }
        }

        $scope = \in_array($path, $sensitive, true) ? FileRemediationService::SCOPE_PUBLIC : (\in_array($path, $content, true) ? FileRemediationService::SCOPE_CONTENT : null);

        if ('' === $path || null === $scope || !$this->files->isRemediable($path, $scope)) {
            Message::addError($this->text->t('controller.fileNotEligible'));

            return $this->back();
        }

        try {
            match ($action) {
                'quarantine' => $this->quarantine($path, $actor, $scope),
                'delete' => $this->delete($path, $actor, $scope),
                default => throw new AccessDeniedException('Unknown file action.'),
            };
        } catch (AccessDeniedException $e) {
            throw $e;
        } catch (FileRemediationException $e) {
            Message::addError($e->getMessage());

            return $this->back();
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite file action failed.', ['action' => $action, 'message' => $e->getMessage()]);
            Message::addError($this->text->t('controller.fileFailed'));

            return $this->back();
        }

        // Refresh findings + score so the resolved finding disappears (#26, #28).
        $this->scanner->reset();

        try {
            $this->scanRunner->run(ScanTrigger::System, $actor, emitLifecycleEvents: false);
        } catch (\Throwable $e) {
            $this->logger?->warning('Security Suite could not re-scan after a file action.', ['message' => $e->getMessage()]);
        }

        return $this->back();
    }

    private function quarantine(string $path, string $actor, string $scope): void
    {
        $entry = $this->files->quarantine($path, $actor, $scope);

        $this->events->recordEvent(
            EventType::RemediationApplied,
            Severity::Success,
            'success',
            'files',
            \sprintf('Exposed file moved out of the web root: %s', $path),
            ['actor' => $actor, 'path' => $path, 'stored' => $entry['stored'], 'action' => 'quarantine'],
        );

        Message::addConfirmation($this->text->t('controller.fileQuarantined', [$path, FileRemediationService::QUARANTINE_DIR]));
    }

    private function delete(string $path, string $actor, string $scope): void
    {
        $this->files->delete($path, $actor, $scope);

        $this->events->recordEvent(
            EventType::RemediationApplied,
            Severity::Warning,
            'success',
            'files',
            \sprintf('Exposed file deleted: %s', $path),
            ['actor' => $actor, 'path' => $path, 'action' => 'delete'],
        );

        Message::addConfirmation($this->text->t('controller.fileDeleted', [$path]));
    }

    private function mayRemediateFiles(): bool
    {
        $user = $this->security->getUser();

        if ($user instanceof BackendUser && $user->isAdmin) {
            return true;
        }

        return $this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Files->value);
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
