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

    /** The rendered package value, read from the fact line. */
    private function packageValue(string $recordBytes): string
    {
        $html = $this->render($recordBytes);

        self::assertSame(1, preg_match('/Package: ([^·<]+?) ·/u', $html, $m), 'no package value in: '.$html);

        return $m[1];
    }

    /**
     * @return iterable<string, array{0: array<string, mixed>, 1: string, 2: string}>
     */
    public static function packageCases(): iterable
    {
        $lapsed = ['license_lifetime' => false, 'license_expires_at' => SignedRecordFactory::now() - 10, 'free_available' => true];

        yield 'demo flag on a pro package' => [['license_is_demo' => true, 'license_lifetime' => false, 'license_expires_at' => SignedRecordFactory::now() + 5 * 86400], 'pro', 'Demo'];
        yield 'pro, no flag' => [[], 'pro', 'Pro'];
        yield 'free, no flag' => [[], 'free', 'Free'];
        yield 'demo package string, no flag' => [[], 'demo', 'Demo'];
        yield 'lapsed pro on the signed free fallback' => [$lapsed, 'pro', 'Free'];
        yield 'lapsed demo on the signed free fallback' => [['license_is_demo' => true] + $lapsed, 'pro', 'Free'];
        yield 'lifetime pro, no flag' => [['license_lifetime' => true, 'license_expires_at' => null], 'pro', 'Pro'];
        yield 'yearly pro, no flag' => [['license_lifetime' => false, 'license_expires_at' => SignedRecordFactory::now() + 365 * 86400], 'pro', 'Pro'];
        yield 'flag false' => [['license_is_demo' => false], 'pro', 'Pro'];
        yield 'flag null' => [['license_is_demo' => null], 'pro', 'Pro'];
        yield 'flag non-boolean string' => [['license_is_demo' => 'yes'], 'pro', 'Pro'];
        yield 'flag integer 1' => [['license_is_demo' => 1], 'pro', 'Pro'];
        yield 'flag false on free' => [['license_is_demo' => false], 'free', 'Free'];
        yield 'trial follows the paid tier' => [[], 'trial', 'Pro'];
    }

    /**
     * @param array<string, mixed> $overrides
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('packageCases')]
    public function testThePackageValueIsExactlyFreeProOrDemo(array $overrides, string $package, string $expected): void
    {
        self::assertSame($expected, $this->packageValue($this->factory->recordBytes($overrides, $package)));
    }

    public function testAPayloadWithoutTheDemoKeyRendersAsBeforeApartFromTheLabel(): void
    {
        $record = $this->factory->recordBytes();
        self::assertArrayNotHasKey('license_is_demo', json_decode($record, true));

        $html = $this->render($record);

        self::assertStringContainsString('var(--green)', $html);
        self::assertStringContainsString('Pro licence active', $html);
        self::assertStringContainsString('Valid until: unlimited', $html);
        self::assertSame('Pro', $this->packageValue($record));
    }

    public function testTheDemoFlagIsDisplayOnlyAndKeepsFullProEntitlement(): void
    {
        $record = $this->factory->recordBytes(['license_is_demo' => true, 'license_lifetime' => false, 'license_expires_at' => SignedRecordFactory::now() + 5 * 86400]);
        $state = $this->factory->resolver($this->connection, $record)->state();

        self::assertTrue($state->valid);
        self::assertTrue($state->demo);
        self::assertTrue($state->isPaid());
        self::assertSame('pro', $state->package);
    }

    public function testThePackageValueIsNeverUppercasedOrTermWorded(): void
    {
        $html = $this->render($this->factory->recordBytes());

        foreach (['PRO', 'Yearly', 'Lifetime', 'Perpetual', 'Trial', 'Subscription'] as $word) {
            self::assertStringNotContainsString('Package: '.$word, $html);
        }
    }

    public function testThePackageValueIsTranslatedAsWritten(): void
    {
        $GLOBALS['TL_LANG'] = [];
        require __DIR__.'/../../contao/languages/de/tl_settings.php';

        $html = $this->render($this->factory->recordBytes([], 'free'));

        self::assertStringContainsString('Paket: Kostenlos ·', $html);
    }

    public function testNoConfiguredDomainIsCalledOut(): void
    {
        $noRoots = SqliteDatabase::create();

        $html = $this->panel(null, null, $noRoots)->render($this->dc());

        self::assertStringContainsString('No domain is configured on any root page', $html);
    }
}
