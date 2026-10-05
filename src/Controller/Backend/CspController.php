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
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspBuildRequest;
use Vtinnovations\ContaoSecuritySuite\Csp\CspException;
use Vtinnovations\ContaoSecuritySuite\Csp\CspPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The state-changing CSP actions for one website root: save the editor draft,
 * apply the compiled policy to `tl_page`, disable Security-Suite-managed CSP,
 * restore the previous native configuration.
 *
 * Guards, in order: POST only + `{action}` whitelisted (route), backend scope
 * (route + Contao's automatic request-token check), an explicit request-token
 * re-check here, the "access the CSP module" permission, and a check that the
 * submitted `{site}` id really is a Contao website root. A submitted `tl_page`
 * id that is not a root is rejected — it is never trusted.
 */
final class CspController
{
    public function __construct(
        private readonly CspApplicator $applicator,
        private readonly SiteRootProvider $roots,
        private readonly CspPresetRegistry $presets,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly RouterInterface $router,
        private readonly ContaoFramework $framework,
        private readonly \Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement,
        private readonly string $csrfTokenName,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function __invoke(Request $request, int $site, string $action): RedirectResponse
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the CSP action.');
        }

        if (!$this->entitlement->isPro()) {
            throw new AccessDeniedException('This Contao Security Suite feature requires a Pro licence.');
        }

        if (!$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Csp->value)) {
            throw new AccessDeniedException('Not allowed to configure the Content Security Policy.');
        }

        if (!$this->roots->isWebsiteRoot($site)) {
            Message::addError($this->translate('errorNotRoot'));

            return $this->back(null);
        }

        $actor = $this->actor();

        try {
            match ($action) {
                'save' => $this->save($request, $site, $actor),
                'apply' => $this->apply($request, $site, $actor),
                'disable' => $this->disableCsp($site, $actor),
                'restore' => $this->restore($site, $actor),
                default => throw new AccessDeniedException('Unknown CSP action.'),
            };
        } catch (CspException $e) {
            Message::addError('' !== $e->key ? \sprintf($this->translate($e->key), ...$e->params) : $e->getMessage());
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite CSP action failed.', ['action' => $action, 'site' => $site, 'message' => $e->getMessage()]);
            Message::addError($this->translate('errorGeneric'));
        }

        return $this->back($site);
    }

    private function save(Request $request, int $site, string $actor): void
    {
        $this->applicator->saveDraft($site, $this->buildRequest($request), $actor);
        Message::addConfirmation($this->translate('savedDraft'));
    }

    private function apply(Request $request, int $site, string $actor): void
    {
        $build = $this->buildRequest($request);
        $this->applicator->saveDraft($site, $build, $actor);
        // The very request that was just previewed and saved is the one compiled and written.
        $result = $this->applicator->apply($site, $actor, $build);

        Message::addConfirmation(\sprintf(
            $this->translate($result->wasNewlyEnabled ? 'appliedEnabled' : 'appliedUpdated'),
            $result->rootBefore->label(),
        ));
    }

    private function disableCsp(int $site, string $actor): void
    {
        $result = $this->applicator->disable($site, $actor);
        Message::addConfirmation(\sprintf($this->translate('disabled'), $result->rootBefore->label()));
    }

    private function restore(int $site, string $actor): void
    {
        $result = $this->applicator->restore($site, $actor);
        Message::addConfirmation(\sprintf($this->translate('restored'), $result->rootBefore->label()));
    }

    private function buildRequest(Request $request): CspBuildRequest
    {
        return CspBuildRequest::fromRequest($request->request->all(), $this->presets->ids());
    }

    private function back(?int $site): RedirectResponse
    {
        $params = ['do' => SecuritySuiteModule::Csp->value];

        if (null !== $site) {
            $params['site'] = $site;
        }

        return new RedirectResponse($this->router->generate('contao_backend', $params));
    }

    private function actor(): string
    {
        $user = $this->security->getUser();

        return $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username ? $user->username : 'unknown';
    }

    private function translate(string $key): string
    {
        $messages = $GLOBALS['TL_LANG']['MSC']['securitySuite']['cspPage']['message'] ?? [];

        return $messages[$key] ?? match ($key) {
            'errorNotRoot' => 'The selected page is not a Contao website root.',
            'errorNoRoot' => 'No website root was selected.',
            'errorInvalidPolicy' => 'The compiled Content Security Policy is not valid and was not applied.',
            'errorNoBackup' => 'There is no previous CSP configuration recorded for website root %d.',
            'errorVerification' => 'The native CSP of website root %d did not match the generated policy after writing; nothing was changed.',
            'errorGeneric' => 'The Content Security Policy could not be updated. See the application log for details.',
            'savedDraft' => 'The CSP configuration draft was saved. Review the generated policy, then apply it.',
            'appliedEnabled' => 'Content Security Policy enabled and applied for "%s".',
            'appliedUpdated' => 'Content Security Policy updated for "%s".',
            'disabled' => 'Security Suite CSP management disabled for "%s". The website root no longer sends a CSP header.',
            'restored' => 'The previous CSP configuration was restored for "%s".',
            default => $key,
        };
    }
}
