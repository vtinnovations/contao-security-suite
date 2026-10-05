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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Backend;

use Contao\CoreBundle\DependencyInjection\Attribute\AsCallback;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Vtinnovations\ContaoSecuritySuite\Edition\EditionRegistrar;
use Vtinnovations\ContaoSecuritySuite\Edition\SessionEntryNotice;
use Vtinnovations\ContaoSecuritySuite\Edition\SignalTransport;
use Vtinnovations\ContaoSecuritySuite\Edition\VendorExchange;
use Vtinnovations\ContaoSecuritySuite\EventListener\LicencePanelListener;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionNotes;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionRecordStore;
use Vtinnovations\ContaoSecuritySuite\Persistence\EditionTombstone;
use Vtinnovations\ContaoSecuritySuite\Persistence\ExchangeJournal;
use Vtinnovations\ContaoSecuritySuite\Security\CanonicalForm;
use Vtinnovations\ContaoSecuritySuite\Security\SealedPackageReader;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SignedRecordFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\SqliteDatabase;

/**
 * The Contao → Settings licence section. It reproduces the established V-T.ONE licence UI (the same
 * server-rendered `input_field` panel File Inspector uses): a coloured status headline, one quiet
 * fact line for an active licence, one text input and the three actions — Verify and Activate,
 * Update, Remove. Only the product name and the field identifier differ.
 */
final class LicencePanelListenerTest extends TestCase
{
    private SignedRecordFactory $factory;
    private Connection $connection;

    protected function setUp(): void
    {
        if (!SignedRecordFactory::isSupported()) {
            self::markTestSkipped('The sodium extension is not available.');
        }

        $this->factory = new SignedRecordFactory();
        $this->connection = SqliteDatabase::create();
        SqliteDatabase::addRoot($this->connection, SignedRecordFactory::HOST, fallback: true);

        $GLOBALS['TL_LANG'] = [];
        require __DIR__.'/../../contao/languages/en/tl_settings.php';
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TL_LANG']);
    }

    private function panel(?string $recordBytes, ?string $servedHost = SignedRecordFactory::HOST, ?Connection $connection = null): LicencePanelListener
    {
        $connection ??= $this->connection;
        $resolver = $this->factory->resolver($connection, $recordBytes, $servedHost);
        $hosts = $this->factory->hosts($connection, $servedHost);
        $notes = new EditionNotes($this->factory->tempDir());
        $anchors = $this->factory->anchors();

        $registrar = new EditionRegistrar(
            new VendorExchange(null),
            new SealedPackageReader(new CanonicalForm(), $anchors),
            $resolver,
            new EditionRecordStore($this->factory->tempDir()),
            $notes,
            new ExchangeJournal($this->factory->tempDir()),
            $hosts,
            $anchors,
            new EditionTombstone($this->factory->tempDir()),
        );

        $entry = new SessionEntryNotice(new SignalTransport(), $resolver, $hosts, new RequestStack());

        // render() never touches Security (only handle() does), so a construct-less instance is safe.
        $security = (new \ReflectionClass(Security::class))->newInstanceWithoutConstructor();

        return new LicencePanelListener($resolver, $registrar, $notes, $hosts, $entry, $security, new class() implements CsrfTokenManagerInterface {
            public function getToken(string $id): CsrfToken
            {
                return new CsrfToken($id, 'tok');
            }

            public function refreshToken(string $id): CsrfToken
            {
                return new CsrfToken($id, 'tok');
            }

            public function removeToken(string $id): ?string
            {
                return null;
            }

            public function isTokenValid(CsrfToken $token): bool
            {
                return true;
            }
        }, 'csrf');
    }

    private function render(?string $recordBytes, ?string $servedHost = SignedRecordFactory::HOST): string
    {
        return $this->panel($recordBytes, $servedHost)->render($this->dc());
    }

    /** render() never touches the DataContainer; a mock satisfies the callback signature. */
    private function dc(): \Contao\DataContainer
    {
        return $this->createMock(\Contao\DataContainer::class);
    }

    public function testTheFieldAndInputIdentifiersMatchTheEstablishedContract(): void
    {
        self::assertSame('secsuite_license_panel', LicencePanelListener::FIELD);

        $reflection = new \ReflectionClass(LicencePanelListener::class);
        $render = $reflection->getMethod('render')->getAttributes(AsCallback::class);
        $handle = $reflection->getMethod('handle')->getAttributes(AsCallback::class);

        self::assertNotEmpty($render);
        self::assertSame(['table' => 'tl_settings', 'target' => 'fields.secsuite_license_panel.input_field'], $render[0]->getArguments());
        self::assertSame('tl_settings', $handle[0]->getArguments()['table']);
        self::assertSame('config.onsubmit', $handle[0]->getArguments()['target']);
    }

    public function testTheHeadingIsTheProductNameAndTheThreeActionsArePresent(): void
    {
        $html = $this->render($this->factory->recordBytes());

        self::assertStringContainsString('<h3>Contao Security Suite</h3>', $html);
        self::assertStringContainsString('id="secsuite_license_panel"', $html);

        // The one text input, exactly as the reference: no value echoed back, autocomplete off.
        self::assertMatchesRegularExpression('/<input type="text" name="secsuite_lic_key" [^>]*value=""/', $html);

        // The three submit buttons post one discriminator, with the reference's operation values.
        self::assertStringContainsString('name="secsuite_lic_op" value="activate"', $html);
        self::assertStringContainsString('name="secsuite_lic_op" value="refresh"', $html);
        self::assertStringContainsString('name="secsuite_lic_op" value="remove"', $html);
        self::assertSame(3, substr_count($html, 'class="tl_submit"'));
        self::assertStringContainsString('Verify and Activate Licence', $html);
    }

    public function testAnActiveProLicenceShowsAGreenHeadlineAndAMaskedKey(): void
    {
        $html = $this->render($this->factory->recordBytes());

        self::assertStringContainsString('var(--green)', $html);
        self::assertStringContainsString('Pro licence active', $html);
        // Recognisable, not reusable: only the last four characters survive.
        self::assertMatchesRegularExpression('/•+0000/', $html);
        self::assertStringNotContainsString('CSS-TEST-0000-0000', $html, 'the full key must never be rendered');
    }

    public function testAFreeInstallationShowsTheRedNoLicenceHeadline(): void
    {
        $html = $this->render(null);

        self::assertStringContainsString('var(--red)', $html);
        self::assertStringContainsString('No active licence', $html);
        // The key field and actions are still there so an admin can activate Pro.
        self::assertStringContainsString('name="secsuite_lic_op" value="activate"', $html);
    }

    public function testNoConfiguredDomainIsCalledOut(): void
    {
        $noRoots = SqliteDatabase::create();

        $html = $this->panel(null, null, $noRoots)->render($this->dc());

        self::assertStringContainsString('No domain is configured on any root page', $html);
    }
}
