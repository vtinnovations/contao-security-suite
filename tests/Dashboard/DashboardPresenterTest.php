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

namespace Vtinnovations\ContaoSecuritySuite\Tests\Dashboard;

use PHPUnit\Framework\TestCase;
use Vtinnovations\ContaoSecuritySuite\Dashboard\DashboardPresenter;
use Vtinnovations\ContaoSecuritySuite\Dashboard\DashboardView;
use Vtinnovations\ContaoSecuritySuite\Presentation\SvgGeometry;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\DashboardDataFactory;
use Vtinnovations\ContaoSecuritySuite\Tests\Fixtures\FrozenClock;

final class DashboardPresenterTest extends TestCase
{
    private function present(bool $empty = false): DashboardView
    {
        $presenter = new DashboardPresenter(new SvgGeometry(), new FrozenClock());

        return $presenter->present($empty ? DashboardDataFactory::empty() : DashboardDataFactory::populated());
    }

    public function testProducesEveryChartTheTemplatesNeed(): void
    {
        $charts = $this->present()->charts;

        self::assertArrayHasKey('scoreRing', $charts);
        self::assertArrayHasKey('scoreTrend', $charts);
        self::assertArrayHasKey('loginSparkline', $charts);
        self::assertArrayHasKey('findingsDonut', $charts);
        self::assertArrayHasKey('activity', $charts);
    }

    public function testActivityGeometryExistsForEveryRange(): void
    {
        $activity = $this->present()->charts['activity'];

        self::assertSame(['7d', '24h', '30d'], array_keys($activity));

        foreach ($activity as $chart) {
            self::assertNotEmpty($chart['series']);
            self::assertNotSame('', $chart['series'][0]['points']);
        }
    }

    public function testHandlesAnEmptyDashboardWithoutAScoreOrLoginThreat(): void
    {
        $view = $this->present(true);

        self::assertNull($view->data->score->total);
        self::assertNull($view->data->loginIntelligence);
        self::assertFalse($view->data->scan->hasRun);
        // A null score must still yield a renderable (zero) ring.
        self::assertSame(0.0, $view->charts['scoreRing']['dash']);
        self::assertSame('', $view->charts['loginSparkline']['points']);
    }

    public function testViewIsNotDemoData(): void
    {
        self::assertFalse($this->present()->data->isDemoData);
        self::assertNotSame('', $this->present()->generatedAt);
    }
}
