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
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingCriteria;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationBusyException;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator;
use Vtinnovations\ContaoSecuritySuite\Remediation\RemediationOutcome;

/**
 * The single entry point for every state-changing remediation action: fix one
 * finding, roll one back, or run a scoped bulk "Fix all".
 *
 * Guards, in order (#32): POST only + `{op}` / `{scope}` whitelisted (route),
 * backend scope (route + Contao's automatic token check), an explicit
 * request-token re-check here, and a remediation capability check — Contao admin,
 * or access to *both* the Security Issues and the Settings modules (altering
 * security configuration is gated on the same permission as changing settings).
 * Remediation is never reachable through GET.
 *
 * All orchestration — preconditions, per-finding isolation, verification,
 * re-scan, history and events — lives in {@see RemediationCoordinator}; this
 * class only translates the request and the result into a redirect + flash.
 */
final class RemediationController
{
    public function __construct(
        private readonly RemediationCoordinator $coordinator,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly RouterInterface $router,
        private readonly ContaoFramework $framework,
        private readonly \Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement,
        private readonly string $csrfTokenName,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function finding(Request $request, int $id, string $op): RedirectResponse
    {
        $this->guard($request);
        $actor = $this->actor();

        try {
            $outcome = match ($op) {
                'fix' => $this->coordinator->remediateFinding($id, $actor),
                'rollback' => $this->coordinator->rollbackFinding($id, $actor),
                default => throw new AccessDeniedException('Unknown remediation operation.'),
            };

            $this->flash($outcome);
        } catch (AccessDeniedException|InvalidRequestTokenException $e) {
            throw $e;
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite remediation action failed.', ['op' => $op, 'finding' => $id, 'message' => $e->getMessage()]);
            Message::addError('The remediation could not be completed. See the application log for details.');
        }

        return $this->back($request, $id);
    }

    public function bulk(Request $request, string $scope): RedirectResponse
    {
        $this->guard($request);
        $actor = $this->actor();

        // A section-scoped run names its section module (#6); a global run does not (#7). The
        // Security Issues screen, when filtered to one finding category, submits that category.
        $section = 'section' === $scope
            ? SecuritySuiteModule::tryFrom((string) $request->request->get('section'))
            : null;
        $category = 'section' === $scope && null === $section
            ? (string) $request->request->get('category')
            : null;
        $category = '' !== (string) $category && \in_array($category, \Vtinnovations\ContaoSecuritySuite\Check\CheckCategory::ids(), true) ? $category : null;

        if ('section' === $scope && null === $section && null === $category) {
            Message::addError('Unknown scope for a section-level remediation.');

            return $this->backTo($request, SecuritySuiteModule::Issues, null);
        }

        if (null !== $section && !$section->ownsFindings()) {
            Message::addError('This Security Suite section does not own any findings.');

            return $this->backTo($request, SecuritySuiteModule::Issues, null);
        }

        // The plan is rebuilt here from live data — the ids in the request are
        // only a confirmation of which compatibility-sensitive fixes to include,
        // never the source of truth (#10, #26).
        $plan = match (true) {
            null !== $section => $this->coordinator->buildSectionPlan($section),
            null !== $category => $this->coordinator->buildPlan('category:'.$category, $category),
            default => $this->coordinator->buildPlan('global'),
        };

        $redirectTo = $section ?? SecuritySuiteModule::Issues;

        // The custom confirmation dialog IS the single deliberate authorisation (#10): `confirm_all`
        // means "run every automatically fixable finding in this scope". Without it (the no-JS
        // server-rendered plan) only the explicitly ticked confirmation-class findings are added.
        $confirmAll = '1' === (string) $request->request->get('confirm_all');
        $confirmed = $this->confirmedIds($request);

        $ids = array_values(array_unique(array_merge(
            $plan->defaultSelection(),
            $confirmAll
                ? $plan->allAutoFixableIds()
                : array_values(array_filter($plan->allAutoFixableIds(), static fn (int $fid): bool => \in_array($fid, $confirmed, true))),
        )));

        if ([] === $ids) {
            Message::addInfo('There are no issues that can be fixed automatically in this scope.');

            return $this->backTo($request, $redirectTo, null);
        }

        try {
            $result = $this->coordinator->remediateBulk($ids, $actor, $plan->scope);

            // "Requires review" (a dependency / compatibility decision) is shown apart from plain
            // "requires administrator action" (#19, #27).
            $review = \count(array_filter(
                $plan->manual,
                static fn ($item): bool => str_starts_with((string) $item->finding->checkKey, 'extensions.'),
            ));
            $manualRemaining = \count($plan->manual) - $review + $result->skipped;

            $this->storeResult($request, [
                'scope' => $plan->scope,
                'section' => $section?->value,
                'fixed' => $result->fixed,
                'failed' => $result->failed + $result->verificationFailed,
                'review' => $review,
                'manual' => $manualRemaining,
            ]);
            Message::addConfirmation(\sprintf(
                'Bulk remediation finished: %d fixed, %d could not be completed, %d still need manual action.',
                $result->fixed,
                $result->failed + $result->verificationFailed,
                $manualRemaining,
            ));
        } catch (RemediationBusyException $e) {
            Message::addError($e->getMessage());
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite bulk remediation failed.', ['scope' => $plan->scope, 'message' => $e->getMessage()]);
            Message::addError('The bulk remediation could not be completed. See the application log for details.');
        }

        return $this->backTo($request, $redirectTo, null);
    }

    /**
     * @param array<string, mixed> $result
     */
    private function storeResult(Request $request, array $result): void
    {
        try {
            if ($request->hasSession()) {
                $request->getSession()->getFlashBag()->set('secsuite_remediation_result', $result);
            }
        } catch (\Throwable) {
            // A flash is best-effort; the Message flash still carries the summary.
        }
    }

    private function backTo(Request $request, SecuritySuiteModule $module, ?int $id): RedirectResponse
    {
        if (SecuritySuiteModule::Issues === $module) {
            return $this->back($request, $id);
        }

        return new RedirectResponse($this->router->generate('contao_backend', ['do' => $module->value]));
    }

    private function guard(Request $request): void
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the remediation action.');
        }

        if (!$this->entitlement->allows(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::REMEDIATION)) {
            throw new AccessDeniedException('Automatic remediation requires Contao Security Suite Pro.');
        }

        if (!$this->mayRemediate()) {
            throw new AccessDeniedException('Not allowed to remediate Security Suite findings.');
        }
    }

    private function mayRemediate(): bool
    {
        $user = $this->security->getUser();

        if ($user instanceof BackendUser && $user->isAdmin) {
            return true;
        }

        return $this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Issues->value)
            && $this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Settings->value);
    }

    private function flash(RemediationOutcome $outcome): void
    {
        match ($outcome->status) {
            RemediationOutcome::FIXED => Message::addConfirmation('Fixed: '.$outcome->message),
            RemediationOutcome::ALREADY_RESOLVED => Message::addInfo('This finding was already resolved — no changes were needed.'),
            RemediationOutcome::ROLLED_BACK => Message::addConfirmation($outcome->message),
            RemediationOutcome::VERIFICATION_FAILED => Message::addError($outcome->message),
            RemediationOutcome::SKIPPED_MANUAL => Message::addError('This finding needs manual or assisted action — it cannot be fixed automatically.'),
            RemediationOutcome::NOT_ELIGIBLE => Message::addError($outcome->message),
            default => Message::addError($outcome->message),
        };
    }

    /**
     * @return list<int>
     */
    private function confirmedIds(Request $request): array
    {
        $raw = $request->request->all()['findings'] ?? [];

        if (!\is_array($raw)) {
            return [];
        }

        return array_values(array_filter(array_map('intval', $raw), static fn (int $v): bool => $v > 0));
    }

    private function back(Request $request, ?int $id): RedirectResponse
    {
        $criteria = FindingCriteria::fromRequest($request->request->all());
        $params = ['do' => SecuritySuiteModule::Issues->value] + $criteria->toQuery();

        if (null !== $id) {
            $params['finding'] = $id;
        }

        return new RedirectResponse($this->router->generate('contao_backend', $params));
    }

    private function actor(): string
    {
        $user = $this->security->getUser();

        return $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username ? $user->username : 'unknown';
    }
}
