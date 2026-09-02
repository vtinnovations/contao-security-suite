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
use Vtinnovations\ContaoSecuritySuite\Issues\FindingActionException;
use Vtinnovations\ContaoSecuritySuite\Issues\FindingActionService;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria;

/**
 * State-changing actions on a security finding: ignore, accept risk, reopen.
 *
 * Guards, in order: POST only (route), backend scope (route + Contao's
 * automatic request-token check), an explicit request-token re-check here, and
 * the "access the Security Issues module" permission. The acting administrator
 * is taken from the authenticated backend session, never from the request body.
 *
 * It only ever changes the finding's own status — never site configuration —
 * and records an audit event for every change (see {@see FindingActionService}).
 */
final class FindingActionController
{
    public function __construct(
        private readonly FindingActionService $actions,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly RouterInterface $router,
        private readonly ContaoFramework $framework,
        private readonly \Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement,
        private readonly string $csrfTokenName,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function __invoke(Request $request, int $id, string $action): RedirectResponse
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the finding action.');
        }

        if (!$this->entitlement->isPro()) {
            throw new AccessDeniedException('This Contao Security Suite feature requires a Pro licence.');
        }

        if (!$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Issues->value)) {
            throw new AccessDeniedException('Not allowed to change Security Suite findings.');
        }

        $actor = $this->actor();
        $reason = $this->text($request->request->get('reason'), 2000);

        try {
            match ($action) {
                'ignore' => $this->actions->ignore($id, $actor, $reason),
                'accept-risk' => $this->actions->acceptRisk($id, $actor, $reason, $this->expiry($request->request->get('expires'))),
                'reopen' => $this->actions->reopen($id, $actor, $reason),
                default => throw new AccessDeniedException('Unknown finding action.'),
            };

            Message::addConfirmation($this->confirmation($action, $id));
        } catch (FindingActionException $e) {
            Message::addError($e->getMessage());
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite finding action failed.', ['action' => $action, 'finding' => $id, 'message' => $e->getMessage()]);
            Message::addError('The finding could not be updated. See the application log for details.');
        }

        return new RedirectResponse($this->backUrl($request, $id));
    }

    private function backUrl(Request $request, int $id): string
    {
        $criteria = FindingCriteria::fromRequest($request->request->all());
        $params = ['do' => SecuritySuiteModule::Issues->value, 'finding' => $id] + $criteria->toQuery();

        return $this->router->generate('contao_backend', $params);
    }

    private function actor(): string
    {
        $user = $this->security->getUser();

        return $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username
            ? $user->username
            : 'unknown';
    }

    private function expiry(mixed $value): ?\DateTimeImmutable
    {
        if (!\is_string($value) || 1 !== preg_match('/^\d{4}-\d{2}-\d{2}$/', $value)) {
            return null;
        }

        try {
            return new \DateTimeImmutable($value.' 00:00:00');
        } catch (\Throwable) {
            return null;
        }
    }

    private function text(mixed $value, int $max): ?string
    {
        if (!\is_string($value)) {
            return null;
        }

        $value = trim($value);

        return '' === $value ? null : mb_substr($value, 0, $max);
    }

    private function confirmation(string $action, int $id): string
    {
        return match ($action) {
            'ignore' => \sprintf('Finding #%d is now ignored.', $id),
            'accept-risk' => \sprintf('The risk of finding #%d has been accepted and recorded.', $id),
            'reopen' => \sprintf('Finding #%d has been reopened.', $id),
            default => \sprintf('Finding #%d updated.', $id),
        };
    }
}
