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
use Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings;

/**
 * Persists a Security Suite settings form submission.
 *
 * Guards: POST only (route), backend scope (route + Contao's automatic token
 * check), an explicit request-token re-check here, and the "access the Settings
 * module" permission. Every value is validated and normalised against
 * {@see \Vtinnovations\ContaoSecuritySuite\Settings\SettingSchema}; security-relevant
 * changes are written to the change history and recorded as one security event.
 */
final class SettingsController
{
    public function __construct(
        private readonly SecuritySuiteSettings $settings,
        private readonly Security $security,
        private readonly ContaoCsrfTokenManager $csrfTokenManager,
        private readonly RouterInterface $router,
        private readonly ContaoFramework $framework,
        private readonly \Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement,
        private readonly string $csrfTokenName,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function __invoke(Request $request): RedirectResponse
    {
        $this->framework->initialize();

        $token = (string) $request->request->get('REQUEST_TOKEN');

        if (!$this->csrfTokenManager->isTokenValid(new CsrfToken($this->csrfTokenName, $token))) {
            throw new InvalidRequestTokenException('Invalid request token for the settings action.');
        }

        if (!$this->entitlement->isPro()) {
            throw new AccessDeniedException('This Contao Security Suite feature requires a Pro licence.');
        }

        if (!$this->security->isGranted(ContaoCorePermissions::USER_CAN_ACCESS_MODULE, SecuritySuiteModule::Settings->value)) {
            throw new AccessDeniedException('Not allowed to change Security Suite settings.');
        }

        try {
            $result = $this->settings->update($request->request->all(), $this->actor());

            foreach ($result->errors as $error) {
                Message::addError('Setting not saved — '.$error);
            }

            if ($result->hasChanges()) {
                Message::addConfirmation(\sprintf(
                    '%d setting(s) updated%s.',
                    \count($result->changedKeys),
                    [] !== $result->securityRelevantChanges ? ' ('.\count($result->securityRelevantChanges).' security-relevant, recorded)' : '',
                ));
            } elseif (!$result->hasErrors()) {
                Message::addInfo('No settings were changed.');
            }
        } catch (\Throwable $e) {
            $this->logger?->error('Security Suite settings update failed.', ['message' => $e->getMessage()]);
            Message::addError('The settings could not be saved. See the application log for details.');
        }

        return new RedirectResponse($this->router->generate('contao_backend', ['do' => SecuritySuiteModule::Settings->value]));
    }

    private function actor(): string
    {
        $user = $this->security->getUser();

        return $user instanceof BackendUser && \is_string($user->username) && '' !== $user->username ? $user->username : 'unknown';
    }
}
