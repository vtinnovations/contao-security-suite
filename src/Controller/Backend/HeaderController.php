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
use Vtinnovations\ContaoSecuritySuite\Csp\SiteRootProvider;
use Vtinnovations\ContaoSecuritySuite\Headers\AppHeaderPolicy;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderCatalog;
use Vtinnovations\ContaoSecuritySuite\Headers\HeaderPresetRegistry;
use Vtinnovations\ContaoSecuritySuite\Navigation\SecuritySuiteModule;

/**
 * The state-changing application-header actions for one website root.
 *
 * Guards, in order: POST only + `{action}` whitelisted (route), backend scope
 * (route + Contao's automatic token check), an explicit request-token re-check
 * here, the "access the HTTP Headers module" permission, and a check that the
 * submitted `{site}` id really is a Contao website root.
 */
final class HeaderController
{
    public function __construct(
        private readonly HeaderApplicator $applicator,
        private readonly SiteRootProvider $roots,
        private readonly HeaderPresetRegistry $presets,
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
            throw new InvalidRequestTokenException('Invalid request token for the header action.');
        }

        if (!$this->entitlement->isPro()) {
            throw new AccessDeniedException('This Contao Security Suite feature requires a Pro licence.');
        }

        if (!$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Headers->value)) {
            throw new AccessDeniedException('Not allowed to configure security headers.');
        }

        if (!$this->roots->isWebsiteRoot($site)) {
            Message::addError('The selected page is not a Contao website root.');

            return $this->back(null);
        }

        $actor = $this->actor();
        $preset = $this->preset($request);
        $policy = $this->buildPolicy($request);

        try {
            match ($action) {
                'save' => $this->save($site, $preset, $policy),
                'apply' => $this->apply($site, $preset, $policy, $actor),
                'disable' => $this->disable($site, $actor),
                default => throw new AccessDeniedException('Unknown header action.'),
            };
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite header action failed.', ['action' => $action, 'site' => $site, 'message' => $e->getMessage()]);
            Message::addError('The security headers could not be updated. See the application log for details.');
        }

        return $this->back($site);
    }

    private function save(int $site, string $preset, AppHeaderPolicy $policy): void
    {
        $this->applicator->saveDraft($site, $preset, $policy, $this->actor());
        Message::addConfirmation('The header configuration draft was saved. Review the generated headers, then apply.');
    }

    private function apply(int $site, string $preset, AppHeaderPolicy $policy, string $actor): void
    {
        $result = $this->applicator->apply($site, $preset, $policy, $actor);
        Message::addConfirmation(\sprintf(
            $result->wasNewlyEnabled
                ? 'Security headers are now applied for "%s". They are added only when not already sent by your server.'
                : 'Security headers updated for "%s".',
            $result->root->label(),
        ));
    }

    private function disable(int $site, string $actor): void
    {
        $result = $this->applicator->disable($site, $actor);
        Message::addConfirmation(\sprintf('Security Suite header management disabled for "%s".', $result->root->label()));
    }

    private function preset(Request $request): string
    {
        $preset = (string) $request->request->get('preset', HeaderPresetRegistry::CUSTOM);

        return \in_array($preset, [HeaderPresetRegistry::RECOMMENDED, HeaderPresetRegistry::STRICT, HeaderPresetRegistry::CUSTOM], true)
            ? $preset
            : HeaderPresetRegistry::CUSTOM;
    }

    private function buildPolicy(Request $request): AppHeaderPolicy
    {
        $r = $request->request;

        $permissions = [];
        foreach (HeaderCatalog::PERMISSIONS_POLICY_FEATURES as $feature) {
            $value = trim((string) $r->get('pp_'.$feature, ''));
            if ('' !== $value) {
                $permissions[$feature] = $value;
            }
        }

        $custom = [];
        foreach (preg_split('/\r\n|\r|\n/', (string) $r->get('customHeaders', '')) ?: [] as $line) {
            $line = trim($line);
            if ('' === $line || !str_contains($line, ':')) {
                continue;
            }
            [$name, $val] = explode(':', $line, 2);
            $name = trim($name);
            if ('' !== $name && !HeaderCatalog::isKnown($name)) {
                $custom[$name] = trim($val);
            }
        }

        return new AppHeaderPolicy(
            contentTypeOptions: $r->getBoolean('contentTypeOptions'),
            referrerPolicy: $this->nullable($r->get('referrerPolicy')),
            frameOptions: $this->nullable($r->get('frameOptions')),
            permissionsPolicy: $permissions,
            crossOriginOpenerPolicy: $this->nullable($r->get('crossOriginOpenerPolicy')),
            crossOriginResourcePolicy: $this->nullable($r->get('crossOriginResourcePolicy')),
            crossOriginEmbedderPolicy: $this->nullable($r->get('crossOriginEmbedderPolicy')),
            customHeaders: $custom,
        );
    }

    private function nullable(mixed $value): ?string
    {
        $value = null !== $value ? trim((string) $value) : '';

        return '' === $value ? null : $value;
    }

    private function back(?int $site): RedirectResponse
    {
        $params = ['do' => SecuritySuiteModule::Headers->value];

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
}
