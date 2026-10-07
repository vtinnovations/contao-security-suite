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

use Contao\CoreBundle\DataContainer\PaletteBuilder;
use Contao\CoreBundle\DataContainer\PaletteManipulator;
use Contao\CoreBundle\DependencyInjection\Attribute\AsCallback;
use Contao\CoreBundle\EventListener\DataContainerCallbackListener;
use Contao\CoreBundle\Framework\ContaoFramework;
use Doctrine\DBAL\Connection;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\Session\Attribute\AttributeBag;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Vtinnovations\ContaoSecuritySuite\EventListener\LicencePanelListener;

/**
 * Runs the Settings integration against the Contao core that is actually installed (the Contao
 * version Composer resolved for this checkout), not against a hand-written stand-in: Contao's own
 * `tl_settings` DCA, its real `PaletteBuilder` and its real callback registry.
 *
 * The integration is only version-neutral if it relies on mechanisms every supported Contao keeps:
 * `PaletteManipulator`, the `input_field` and `onsubmit` callbacks, and the shared legend. These
 * tests fail the moment a Contao release changes one of them.
 */
final class ContaoSettingsCompatibilityTest extends TestCase
{
    private const OUR_DCA = __DIR__.'/../../contao/dca/tl_settings.php';
    private const LEGEND = 'vtone_licence_legend';

    protected function setUp(): void
    {
        $GLOBALS['TL_DCA'] = [];
        $GLOBALS['TL_LANG'] = [];
    }

    protected function tearDown(): void
    {
        unset($GLOBALS['TL_DCA'], $GLOBALS['TL_LANG']);
    }

    private function loadCore(): void
    {
        $core = \dirname((string) (new \ReflectionClass(PaletteBuilder::class))->getFileName(), 3).'/contao/dca/tl_settings.php';

        self::assertFileExists($core, 'The installed Contao core must ship its tl_settings DCA.');
        include $core;
    }

    private function otherProduct(string $field): void
    {
        PaletteManipulator::create()
            ->addLegend(self::LEGEND, null, PaletteManipulator::POSITION_PREPEND)
            ->addField($field, self::LEGEND, PaletteManipulator::POSITION_APPEND)
            ->applyToPalette('default', 'tl_settings');

        $GLOBALS['TL_DCA']['tl_settings']['fields'][$field] = ['eval' => ['doNotSaveEmpty' => true]];
    }

    /** @return list<array{key: string, class: string, fields: list<string>}> */
    private function boxes(): array
    {
        $bag = new AttributeBag('_contao_be_attributes');
        $bag->setName('contao_backend');
        $session = new Session(new MockArraySessionStorage());
        $session->registerBag($bag);
        $request = new Request();
        $request->setSession($session);
        $stack = new RequestStack();
        $stack->push($request);

        $builder = new PaletteBuilder(
            $this->createMock(ContaoFramework::class),
            $stack,
            $this->createMock(Security::class),
            $this->createMock(Connection::class),
        );

        // An empty backend session bag is "no stored fieldset state": a first visit.
        return $builder->getBoxes((string) $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'], 'tl_settings');
    }

    /** @return list<array{key: string, class: string, fields: list<string>}> */
    private function licenceBoxes(array $boxes): array
    {
        return array_values(array_filter($boxes, static fn (array $box): bool => self::LEGEND === $box['key']));
    }

    public function testCoreSettingsPaletteGainsExactlyOneSharedLegendWithOurField(): void
    {
        $this->loadCore();
        $coreFields = array_keys($GLOBALS['TL_DCA']['tl_settings']['fields']);
        include self::OUR_DCA;

        $licence = $this->licenceBoxes($this->boxes());

        self::assertCount(1, $licence, 'Exactly one shared V-T.ONE legend box.');
        self::assertSame([LicencePanelListener::FIELD], $licence[0]['fields']);

        $all = array_merge(...array_map(static fn (array $b): array => $b['fields'], $this->boxes()));

        foreach (['adminEmail', 'dateFormat', 'defaultChmod'] as $coreField) {
            self::assertContains($coreField, $all, 'Core settings stay in the palette: '.$coreField);
        }

        self::assertSame(1, \count(array_keys($all, LicencePanelListener::FIELD, true)), 'Field rendered once.');
        self::assertSame($coreFields, array_values(array_intersect(array_keys($GLOBALS['TL_DCA']['tl_settings']['fields']), $coreFields)));
    }

    /** @return iterable<string, array{bool}> */
    public static function installOrders(): iterable
    {
        yield 'other V-T.ONE product first' => [true];
        yield 'Security Suite first' => [false];
    }

    /**
     * @dataProvider installOrders
     */
    public function testTwoVtOneProductsCoexistInEitherInstallOrder(bool $otherFirst): void
    {
        $this->loadCore();

        if ($otherFirst) {
            $this->otherProduct('fi_license_panel');
            include self::OUR_DCA;
        } else {
            include self::OUR_DCA;
            $this->otherProduct('fi_license_panel');
        }

        $licence = $this->licenceBoxes($this->boxes());

        self::assertCount(1, $licence, 'One legend, never two.');
        self::assertEqualsCanonicalizing([LicencePanelListener::FIELD, 'fi_license_panel'], $licence[0]['fields']);
        self::assertSame(1, substr_count((string) $GLOBALS['TL_DCA']['tl_settings']['palettes']['default'], '{'.self::LEGEND.'}'));
        self::assertArrayHasKey('fi_license_panel', $GLOBALS['TL_DCA']['tl_settings']['fields'], 'The other product keeps its field.');
        self::assertArrayHasKey(LicencePanelListener::FIELD, $GLOBALS['TL_DCA']['tl_settings']['fields']);
    }

    public function testTheCallbacksResolveThroughContaosOwnRegistry(): void
    {
        $this->loadCore();
        include self::OUR_DCA;

        $callbacks = [];

        foreach ((new \ReflectionClass(LicencePanelListener::class))->getMethods() as $method) {
            foreach ($method->getAttributes(AsCallback::class) as $attribute) {
                $args = $attribute->getArguments();
                $target = $args['target'];

                // Mirrors DataContainerCallbackPass: a target not ending in "_callback" gets it appended.
                if (!str_ends_with($target, '_callback')) {
                    $target .= '_callback';
                }

                $callbacks[$args['table']][$target][$args['priority'] ?? 0][] = [
                    'service' => LicencePanelListener::class,
                    'method' => $method->getName(),
                ];
            }
        }

        $registry = new DataContainerCallbackListener($this->createMock(ContaoFramework::class));
        $registry->setCallbacks($callbacks);
        $registry->onLoadDataContainer('tl_settings');

        self::assertSame(
            [LicencePanelListener::class, 'render'],
            $GLOBALS['TL_DCA']['tl_settings']['fields'][LicencePanelListener::FIELD]['input_field_callback'],
            'Drawn by the input_field callback, the one hook that renders a custom row in DC_File.',
        );
        self::assertContains(
            [LicencePanelListener::class, 'handle'],
            $GLOBALS['TL_DCA']['tl_settings']['config']['onsubmit_callback'],
            'Operations run from the settings form submission.',
        );
    }

    public function testCallbackSignaturesMatchWhatContaoCalls(): void
    {
        // DC_File / DataContainer::row() calls input_field_callback($dc, $xlabel); DC_File::edit()
        // calls onsubmit_callback($dc).
        $render = new ReflectionMethod(LicencePanelListener::class, 'render');
        $handle = new ReflectionMethod(LicencePanelListener::class, 'handle');

        self::assertGreaterThanOrEqual(2, $render->getNumberOfParameters());
        self::assertTrue($render->hasReturnType() && 'string' === (string) $render->getReturnType());
        self::assertSame(1, $handle->getNumberOfParameters());
    }
}
