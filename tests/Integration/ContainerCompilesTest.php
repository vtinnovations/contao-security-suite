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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Integration;

use Contao\CoreBundle\Csrf\ContaoCsrfTokenManager;
use Contao\CoreBundle\Framework\ContaoFramework;
use Contao\CoreBundle\Routing\ScopeMatcher;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Loader\YamlFileLoader;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Routing\RouterInterface;
use Vtinnovations\ContaoSecuritySuite\Check\SecurityCheck;
use Vtinnovations\ContaoSecuritySuite\Csp\CspApplicator;
use Vtinnovations\ContaoSecuritySuite\Csp\CspOverview;
use Vtinnovations\ContaoSecuritySuite\Dashboard\DashboardDataProviderInterface;
use Vtinnovations\ContaoSecuritySuite\Events\EventFeedService;
use Vtinnovations\ContaoSecuritySuite\Issues\FindingActionService;
use Vtinnovations\ContaoSecuritySuite\Issues\FindingListService;
use Vtinnovations\ContaoSecuritySuite\LoginSecurity\LoginSecurityOverview;
use Vtinnovations\ContaoSecuritySuite\Scan\ScanRunner;

/**
 * Compiles the bundle's DI configuration with the same autowiring rules the
 * kernel uses, standing in only the Contao / Symfony services the suite
 * consumes. It catches broken service wiring — a renamed class, a missing
 * argument, a value object left in autodiscovery — without a booted kernel.
 */
final class ContainerCompilesTest extends TestCase
{
    private function compile(): ContainerBuilder
    {
        $container = new ContainerBuilder();

        foreach ([
            'kernel.environment' => 'prod',
            'kernel.debug' => false,
            'kernel.project_dir' => \dirname(__DIR__, 2),
            'contao.security.two_factor.enforce_backend' => false,
            'contao.csrf_token_name' => 'contao_csrf_token',
            // Normally set by VtinnovationsContaoSecuritySuiteExtension::load();
            // an empty ring is enough to prove the wiring here.
            'contao_security_suite.release_anchors' => [],
        ] as $key => $value) {
            $container->setParameter($key, $value);
        }

        foreach ([
            'database_connection' => Connection::class,
            'contao.framework' => ContaoFramework::class,
            'contao.routing.scope_matcher' => ScopeMatcher::class,
            'contao.csrf.token_manager' => ContaoCsrfTokenManager::class,
            'request_stack' => RequestStack::class,
            'router' => RouterInterface::class,
            RouterInterface::class => RouterInterface::class,
            Security::class => Security::class,
            ContaoCsrfTokenManager::class => ContaoCsrfTokenManager::class,
            ContaoFramework::class => ContaoFramework::class,
            Connection::class => Connection::class,
            'twig' => \Twig\Environment::class,
            \Twig\Environment::class => \Twig\Environment::class,
        ] as $id => $class) {
            $definition = new Definition($class);
            $definition->setSynthetic(true)->setPublic(true);
            $container->setDefinition($id, $definition);
        }

        (new YamlFileLoader($container, new FileLocator(__DIR__.'/../../src/Resources/config')))->load('services.yaml');

        // Only interested in wiring; skip the removing passes that would drop
        // the synthetic stubs.
        $container->getCompilerPassConfig()->setRemovingPasses([]);
        $container->getCompilerPassConfig()->setAfterRemovingPasses([]);
        $container->compile();

        return $container;
    }

    public function testTheContainerCompiles(): void
    {
        $container = $this->compile();

        self::assertTrue($container->has(ScanRunner::class));
        self::assertTrue($container->has(FindingListService::class));
        self::assertTrue($container->has(FindingActionService::class));
        self::assertTrue($container->has(EventFeedService::class));
        self::assertTrue($container->has(LoginSecurityOverview::class));
        self::assertTrue($container->has(DashboardDataProviderInterface::class));
        self::assertTrue($container->has(CspOverview::class));
        self::assertTrue($container->has(CspApplicator::class));

        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Headers\HeaderOverview::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Headers\HeaderApplicator::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Users\UserAccessOverview::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Files\FileSecurityOverview::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Extensions\ExtensionSecurityOverview::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Controller\Backend\HeaderController::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Controller\Backend\FileBaselineController::class));

        // System / Reports / Settings stage.
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\System\SystemOverview::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Settings\SecuritySuiteSettings::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Settings\SettingsOverview::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Reports\ReportsOverview::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Reports\ReportBuilder::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Controller\Backend\SettingsController::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Controller\Backend\ReportExportController::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Persistence\RetentionService::class));

        // Settings-derived services resolve through the settings factory.
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\LoginIntelligence\DetectionThresholds::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Persistence\RetentionPolicy::class));

        // One-click remediation stage.
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Remediation\RemediationRegistry::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Remediation\RemediationCoordinator::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Remediation\RemediationInsight::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Remediation\RemediationVerifier::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Controller\Backend\RemediationController::class));

        // Remediation completion pass: every handler and every guidance source is registered, and
        // the registries receive them through their tagged iterators.
        self::assertCount(15, $container->findTaggedServiceIds('contao_security_suite.remediation_handler'));
        self::assertCount(6, $container->findTaggedServiceIds('contao_security_suite.guidance_source'));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Remediation\GuidanceRegistry::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Remediation\RemediationText::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\System\UserIniFile::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Extensions\ComposerRunner::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\EventListener\PhpVersionHeaderListener::class));

        // V&T.ONE Free/Pro licensing stage.
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Edition\EditionResolver::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Edition\EditionRegistrar::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Edition\VendorExchange::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Edition\UsageSignal::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Edition\SessionEntryNotice::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Security\ReleaseAnchors::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Security\SealedPackageReader::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Security\DeliveryAuthenticator::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Site\HostInventory::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Persistence\EditionRecordStore::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Persistence\EditionTombstone::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Persistence\ExchangeJournal::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\EventListener\LicencePanelListener::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\EventListener\DeferredSignalListener::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Controller\RecordDeliveryController::class));
        self::assertTrue($container->has(\Vtinnovations\ContaoSecuritySuite\Cron\EditionRefreshCron::class));
    }

    public function testEveryRemediationHandlerIsRegisteredAndTagged(): void
    {
        $container = $this->compile();
        $tagged = $container->findTaggedServiceIds('contao_security_suite.remediation_handler');

        self::assertGreaterThanOrEqual(3, \count($tagged));

        foreach (array_keys($tagged) as $id) {
            self::assertTrue(is_a($id, \Vtinnovations\ContaoSecuritySuite\Remediation\RemediationHandler::class, true), $id);
        }
    }

    public function testEveryLocalSecurityCheckIsRegisteredAndTagged(): void
    {
        $container = $this->compile();
        $tagged = $container->findTaggedServiceIds('contao_security_suite.check');

        self::assertGreaterThanOrEqual(9, \count($tagged));

        foreach (array_keys($tagged) as $id) {
            self::assertTrue(is_a($id, SecurityCheck::class, true), $id);
        }
    }
}
